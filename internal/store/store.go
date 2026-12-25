// Package store opens the PostgreSQL database, keeps its schema current and
// confines every query to one tenant.
//
// Two logins are used. Migrate runs with the one that owns the tables. Open,
// which serves requests, runs with one that cannot change the schema.
package store

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"sort"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tkingovr/keyphoenix/internal/secretbox"
)

//go:embed migrations/*.sql
var migrations embed.FS

// AppRole is the database role that carries the rights for serving requests.
// It owns nothing and cannot bypass row-level security. The serving login is a
// member of it and has no other rights.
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
	// LockAlerts lets one worker at a time decide which alerts are due.
	LockAlerts = 7_400_005
)

// DB gives access to one tenant's rows at a time.
type DB struct {
	pool *pgxpool.Pool
	// DefaultTenant is the organization people sign in to. The first release
	// creates only this one.
	DefaultTenant string
}

// ErrLogin means the serving login has rights it must not have.
var ErrLogin = errors.New("KEYPHOENIX_DATABASE_URL must be a login that only serves: not a superuser, not the owner of the tables, " +
	"and unable to bypass row-level security. Use a separate login for KEYPHOENIX_MIGRATION_DATABASE_URL; see docs/install.md")

// Open connects as the login that serves requests. That login must hold only
// AppRole's rights: Open refuses one that owns the tables or could change the
// schema, so that no flaw in a query can reach past tenant isolation or edit
// the audit log. It never changes the schema; Migrate does, with another login.
func Open(ctx context.Context, url string) (*DB, error) {
	config, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, errors.New("KEYPHOENIX_DATABASE_URL is not a valid PostgreSQL address") // the cause may repeat the password
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, err
	}
	db := &DB{pool: pool}
	if err := db.check(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return db, nil
}

func (d *DB) check(ctx context.Context) error {
	var migrated bool
	if err := d.pool.QueryRow(ctx, `SELECT to_regclass('public.schema_migrations') IS NOT NULL`).Scan(&migrated); err != nil {
		return err
	}
	names, err := migrationNames()
	if err != nil {
		return err
	}
	pending := len(names)
	if migrated {
		if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM unnest($1::text[]) AS n WHERE n NOT IN (SELECT name FROM schema_migrations)`, names).Scan(&pending); err != nil {
			return fmt.Errorf("read the schema version: %w", err)
		}
	}
	if pending > 0 {
		return errors.New("the database is not up to date; run: keyphoenix migrate")
	}
	var privileged bool
	err = d.pool.QueryRow(ctx, `SELECT
		(SELECT rolsuper OR rolbypassrls OR rolcreaterole FROM pg_roles WHERE rolname = current_user)
		OR EXISTS (SELECT 1 FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'S', 'v', 'f')
			AND pg_has_role(current_user, c.relowner, 'MEMBER'))
		OR EXISTS (SELECT 1 FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace AND pg_has_role(current_user, p.proowner, 'MEMBER'))
		OR has_schema_privilege(current_user, 'public', 'CREATE')
		OR has_table_privilege(current_user, 'audit_events', 'UPDATE, DELETE, TRUNCATE')`).Scan(&privileged)
	if err != nil {
		return err
	}
	if privileged {
		return ErrLogin
	}
	err = d.pool.QueryRow(ctx, `SELECT id::text FROM tenants WHERE is_default`).Scan(&d.DefaultTenant)
	if err != nil {
		return fmt.Errorf("the serving login cannot read the database; grant it the role %s: %w", AppRole, err)
	}
	return nil
}

// Keyring unwraps the data keys of one purpose with the key that wraps them:
// the worker key for secretbox.WorkerPurposes, otherwise the master key.
func (d *DB) Keyring(ctx context.Context, wrapping []byte, purpose string) (*secretbox.Keyring, error) {
	rows, err := d.pool.Query(ctx, `SELECT id, wrapped, retired_at IS NULL FROM data_keys WHERE purpose = $1`, purpose)
	if err != nil {
		return nil, err
	}
	ring := &secretbox.Keyring{Purpose: purpose, Keys: map[string][]byte{}}
	var id string
	var wrapped []byte
	var current bool
	_, err = pgx.ForEachRow(rows, []any{&id, &wrapped, &current}, func() error {
		key, err := secretbox.UnwrapKey(wrapping, purpose, id, wrapped)
		if err != nil {
			return err
		}
		ring.Keys[id] = key
		if current {
			ring.Current = id
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if ring.Current == "" {
		return nil, errors.New("the database has no " + purpose + " key; run: keyphoenix migrate")
	}
	return ring, nil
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

func migrationNames() ([]string, error) {
	names, err := fs.Glob(migrations, "migrations/*.sql")
	sort.Strings(names)
	return names, err
}

// Migrate brings the schema up to date and makes sure that every data key
// exists. It needs the login that owns the tables, which the server itself
// never uses, and both outside keys, to wrap new data keys.
func Migrate(ctx context.Context, url string, masterKey, workerKey []byte) error {
	if hmac.Equal(masterKey, workerKey) {
		return errors.New("KEYPHOENIX_WORKER_KEY must differ from KEYPHOENIX_MASTER_KEY, or the web server could use it")
	}
	config, err := pgx.ParseConfig(url)
	if err != nil {
		return errors.New("KEYPHOENIX_MIGRATION_DATABASE_URL is not a valid PostgreSQL address") // the cause may repeat the password
	}
	names, err := migrationNames()
	if err != nil {
		return err
	}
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
		if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
				name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());
			GRANT SELECT ON schema_migrations TO `+AppRole); err != nil {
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
			return secretbox.ErrMasterKey
		}
		for _, purpose := range secretbox.Purposes {
			id, key := secretbox.NewKeyID(), secretbox.NewKey()
			var public []byte
			if purpose == secretbox.AuditCheckpoints {
				public = ed25519.NewKeyFromSeed(key).Public().(ed25519.PublicKey)
			}
			wrapping := masterKey
			if slices.Contains(secretbox.WorkerPurposes, purpose) {
				wrapping = workerKey
				if err := adopt(ctx, tx, purpose, masterKey, workerKey); err != nil {
					return err
				}
			}
			wrapped, err := secretbox.WrapKey(wrapping, purpose, id, key)
			clear(key)
			if err != nil {
				return err
			}
			kekID, err := secretbox.KeyID(wrapping)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO data_keys (id, purpose, wrapped, kek_id, public_key) VALUES ($1, $2, $3, $4, $5)
				ON CONFLICT (purpose) WHERE retired_at IS NULL DO NOTHING`, id, purpose, wrapped, kekID, public); err != nil {
				return err
			}
		}
		return nil
	})
}

// adopt checks that the worker key opens the data keys of a purpose. Before
// there was a worker key the master key wrapped them, so keys that it still
// opens are wrapped again with the worker key.
func adopt(ctx context.Context, tx pgx.Tx, purpose string, masterKey, workerKey []byte) error {
	all, err := dataKeys(ctx, tx, []string{purpose})
	if err != nil {
		return err
	}
	for _, k := range all {
		if _, err := secretbox.UnwrapKey(workerKey, k.purpose, k.id, k.wrapped); err == nil {
			continue
		}
		if err := k.rewrap(ctx, tx, masterKey, workerKey); err != nil {
			return err
		}
	}
	return nil
}

type dataKey struct {
	id, purpose string
	wrapped     []byte
}

func dataKeys(ctx context.Context, tx pgx.Tx, purposes []string) ([]dataKey, error) {
	rows, err := tx.Query(ctx, `SELECT id, purpose, wrapped FROM data_keys WHERE purpose = ANY($1) FOR UPDATE`, purposes)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (k dataKey, err error) { return k, r.Scan(&k.id, &k.purpose, &k.wrapped) })
}

func (k dataKey) rewrap(ctx context.Context, tx pgx.Tx, from, to []byte) error {
	wrapped, err := secretbox.Rewrap(from, to, k.purpose, k.id, k.wrapped)
	if err != nil {
		return err
	}
	kekID, err := secretbox.KeyID(to)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE data_keys SET wrapped = $2, kek_id = $3 WHERE id = $1`, k.id, wrapped, kekID)
	return err
}

// RotateMasterKey wraps the audit keys with a new master key. Nothing that the
// data keys protect changes, so the audit chain stays valid. It needs the login
// that owns the tables. Restart the server and the worker with the new master
// key afterwards.
func RotateMasterKey(ctx context.Context, url string, from, to []byte) (keys int, err error) {
	return rotate(ctx, url, secretbox.MasterPurposes, from, to, true)
}

// RotateWorkerKey does the same for the worker key, which only the worker has.
func RotateWorkerKey(ctx context.Context, url string, from, to []byte) (keys int, err error) {
	return rotate(ctx, url, secretbox.WorkerPurposes, from, to, false)
}

func rotate(ctx context.Context, url string, purposes []string, from, to []byte, master bool) (keys int, err error) {
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		return 0, errors.New("cannot connect with KEYPHOENIX_MIGRATION_DATABASE_URL")
	}
	defer conn.Close(ctx)
	check, err := secretbox.DeriveKey(to, "key-check")
	if err != nil {
		return 0, err
	}
	err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockMigrate); err != nil {
			return err
		}
		all, err := dataKeys(ctx, tx, purposes)
		if err != nil {
			return err
		}
		for _, k := range all {
			if err := k.rewrap(ctx, tx, from, to); err != nil {
				return err
			}
		}
		keys = len(all)
		if !master {
			return nil
		}
		_, err = tx.Exec(ctx, `UPDATE instance SET key_check = $1`, check)
		return err
	})
	return keys, err
}
