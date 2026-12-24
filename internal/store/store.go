// Package store opens the PostgreSQL database, keeps its schema current and
// confines every query to one tenant.
package store

import (
	"context"
	"crypto/hmac"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"sort"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tkingovr/keyphoenix/internal/secretbox"
)

//go:embed migrations/*.sql
var migrations embed.FS

// AppRole is the database role that serves requests. It owns nothing and
// cannot bypass row-level security.
const AppRole = "keyphoenix_app"

// Advisory lock numbers. They only need to differ from each other.
const (
	lockMigrate = 7_400_001
	// LockAudit orders a tenant's audit entries.
	LockAudit = 7_400_002
	// LockUsers guards rules that span users, such as "keep one administrator".
	LockUsers = 7_400_003
	// LockConnections guards the rule that made-up and real data never mix.
	LockConnections = 7_400_004
)

// DB gives access to one tenant's rows at a time.
type DB struct {
	pool *pgxpool.Pool
	// DefaultTenant is the organization people sign in to. The first release
	// creates only this one.
	DefaultTenant string
	// Superuser is true when the login itself has unlimited rights, which
	// weakens every protection that relies on AppRole.
	Superuser bool
}

// Open applies missing migrations, checks that masterKey is the one this
// database was created with, and connects as AppRole.
func Open(ctx context.Context, url string, masterKey []byte) (*DB, error) {
	config, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, errors.New("KEYPHOENIX_DATABASE_URL is not a valid PostgreSQL address") // the cause may repeat the password
	}
	if err := prepare(ctx, config.ConnConfig, masterKey); err != nil {
		return nil, err
	}
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET ROLE "+AppRole)
		return err
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, err
	}
	db := &DB{pool: pool}
	var bypass bool
	err = pool.QueryRow(ctx, `SELECT (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user),
		(SELECT rolsuper FROM pg_roles WHERE rolname = session_user),
		(SELECT id::text FROM tenants WHERE is_default)`).Scan(&bypass, &db.Superuser, &db.DefaultTenant)
	if err == nil && bypass {
		err = fmt.Errorf("database role %s can bypass tenant isolation; remove its SUPERUSER and BYPASSRLS attributes", AppRole)
	}
	if err != nil {
		pool.Close()
		return nil, err
	}
	return db, nil
}

// Close releases all connections.
func (d *DB) Close() { d.pool.Close() }

// Ping checks that the database answers.
func (d *DB) Ping(ctx context.Context) error { return d.pool.Ping(ctx) }

// InTenant runs fn in a transaction that can only see and write one tenant's
// rows. It commits if fn returns nil.
func (d *DB) InTenant(ctx context.Context, tenant string, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1::uuid::text, true)`, tenant); err != nil {
			return err
		}
		return fn(tx)
	})
}

// Tenants lists every tenant, for background jobs.
func (d *DB) Tenants(ctx context.Context) ([]string, error) {
	rows, err := d.pool.Query(ctx, `SELECT id::text FROM tenants ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// TenantOf returns the tenant a transaction is confined to.
func TenantOf(ctx context.Context, tx pgx.Tx) (id string, err error) {
	err = tx.QueryRow(ctx, `SELECT current_tenant()::text`).Scan(&id)
	return id, err
}

// Lock holds one of the Lock numbers for the current tenant until the
// transaction ends.
func Lock(ctx context.Context, tx pgx.Tx, lock int) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, hashtext(current_tenant()::text))`, int32(lock))
	return err
}

// IsUnique reports whether err is a uniqueness violation.
func IsUnique(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505"
}

func prepare(ctx context.Context, config *pgx.ConnConfig, masterKey []byte) error {
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	keyCheck, err := secretbox.DeriveKey(masterKey, "key-check")
	if err != nil {
		return err
	}
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	// Roles belong to the whole database server, so another database may have
	// created this one already, or be creating it now.
	if _, err := conn.Exec(ctx, `DO $$ BEGIN
			IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '`+AppRole+`') THEN
				CREATE ROLE `+AppRole+` NOLOGIN;
			END IF;
		EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
		END $$`); err != nil {
		return fmt.Errorf("create database role %s: %w", AppRole, err)
	}
	// One transaction: a failed upgrade leaves the old schema untouched.
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockMigrate); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DO $$ BEGIN
				IF NOT pg_has_role(current_user, '`+AppRole+`', 'SET') THEN GRANT `+AppRole+` TO CURRENT_USER; END IF;
			END $$;
			CREATE TABLE IF NOT EXISTS schema_migrations (
				name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
			return err
		}
		for _, name := range names {
			tag, err := tx.Exec(ctx, `INSERT INTO schema_migrations (name) VALUES ($1) ON CONFLICT DO NOTHING`, name)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				continue
			}
			sql, err := migrations.ReadFile(name)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, string(sql)); err != nil {
				return fmt.Errorf("apply %s: %w", name, err)
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO instance (key_check) VALUES ($1) ON CONFLICT DO NOTHING`, keyCheck); err != nil {
			return err
		}
		var stored []byte
		if err := tx.QueryRow(ctx, `SELECT key_check FROM instance`).Scan(&stored); err != nil {
			return err
		}
		if !hmac.Equal(stored, keyCheck) {
			return errors.New("the master key does not match this database; restore the original KEYPHOENIX_MASTER_KEY")
		}
		return nil
	})
}
