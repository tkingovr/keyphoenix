// Package storetest gives each test its own empty database.
package storetest

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tkingovr/keyphoenix/internal/secretbox"
	"github.com/tkingovr/keyphoenix/internal/store"
)

// MasterKey and WorkerKey are the keys every test database is created with.
var (
	MasterKey = []byte("0123456789abcdef0123456789abcdef")
	WorkerKey = []byte("fedcba9876543210fedcba9876543210")
)

// URL creates a database that is dropped when the test ends, and returns its
// address. It needs KEYPHOENIX_TEST_DATABASE_URL.
func URL(t *testing.T) string {
	t.Helper()
	admin := os.Getenv("KEYPHOENIX_TEST_DATABASE_URL")
	if admin == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("KEYPHOENIX_TEST_DATABASE_URL must be set in CI")
		}
		t.Skip("set KEYPHOENIX_TEST_DATABASE_URL to run database tests")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	name := "kp_test_" + strings.ToLower(rand.Text())
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := conn.Exec(ctx, fmt.Sprintf("DROP DATABASE %s WITH (FORCE)", name)); err != nil {
			t.Error(err)
		}
		_ = conn.Close(ctx)
	})
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}

// servingRole is the login the tests serve with. Roles belong to the whole
// database server, so every test database shares it.
const servingRole = "kp_test_serving"

// ServingURL returns the address of the same database for the login that only
// serves. Migrate must have run first, because it creates the role's rights.
func ServingURL(t *testing.T, admin string) string {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	// Test binaries run at the same time, so another may be creating the role.
	if _, err := conn.Exec(ctx, fmt.Sprintf(`DO $$ BEGIN
			IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '%[1]s') THEN
				CREATE ROLE %[1]s LOGIN PASSWORD 'test';
			END IF;
		EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
		END $$`, servingRole)); err != nil {
		t.Fatal(err)
	}
	var member bool
	if err := conn.QueryRow(ctx, `SELECT pg_has_role($1, $2, 'USAGE')`, servingRole, store.AppRole).Scan(&member); err != nil {
		t.Fatal(err)
	}
	if !member {
		// Two concurrent grants of the same role can collide; the loser finds it granted.
		if _, err := conn.Exec(ctx, fmt.Sprintf(`GRANT %s TO %s`, store.AppRole, servingRole)); err != nil {
			if err := conn.QueryRow(ctx, `SELECT pg_has_role($1, $2, 'USAGE')`, servingRole, store.AppRole).Scan(&member); err != nil || !member {
				t.Fatal(err)
			}
		}
	}
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(servingRole, "test")
	return u.String()
}

// Open returns a migrated database, reached as the login that only serves.
func Open(t *testing.T) *store.DB {
	t.Helper()
	u := URL(t)
	ctx := context.Background()
	if err := store.Migrate(ctx, u, MasterKey, WorkerKey); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(ctx, ServingURL(t, u))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	urls.Store(db, u)
	return db
}

// Keyring returns the database's data keys of one purpose.
func Keyring(t *testing.T, db *store.DB, purpose string) *secretbox.Keyring {
	t.Helper()
	key := MasterKey
	if slices.Contains(secretbox.WorkerPurposes, purpose) {
		key = WorkerKey
	}
	ring, err := db.Keyring(context.Background(), key, purpose)
	if err != nil {
		t.Fatal(err)
	}
	return ring
}

var urls sync.Map // *store.DB to its owner's address

// Admin returns an unrestricted connection to the same database, for tests that
// act as someone who controls the database server.
func Admin(t *testing.T, db *store.DB) *pgxpool.Pool {
	t.Helper()
	u, _ := urls.Load(db)
	pool, err := pgxpool.New(context.Background(), u.(string))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// URLOf returns the address that Admin uses, for tests that run a database tool.
func URLOf(db *store.DB) string {
	u, _ := urls.Load(db)
	return u.(string)
}
