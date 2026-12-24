// Package storetest gives each test its own empty database.
package storetest

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tkingovr/keyphoenix/internal/store"
)

// MasterKey is the key every test database is created with.
var MasterKey = []byte("0123456789abcdef0123456789abcdef")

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

// Open returns a migrated database, limited to the server's own role.
func Open(t *testing.T) *store.DB {
	t.Helper()
	u := URL(t)
	db, err := store.Open(context.Background(), u, MasterKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	urls.Store(db, u)
	return db
}

var urls sync.Map // *store.DB to its address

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
