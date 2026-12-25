package store_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/tkingovr/keyphoenix/internal/secretbox"
	"github.com/tkingovr/keyphoenix/internal/store"
	"github.com/tkingovr/keyphoenix/internal/store/storetest"
)

var ctx = context.Background()

func TestMigrateTwiceAndWrongKey(t *testing.T) {
	url := storetest.URL(t)
	if _, err := store.Open(ctx, url); err == nil || !strings.Contains(err.Error(), "keyphoenix migrate") {
		t.Fatalf("an empty database opened: %v", err)
	}
	for range 2 {
		if err := store.Migrate(ctx, url, storetest.MasterKey, storetest.WorkerKey); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Migrate(ctx, url, secretbox.NewKey(), storetest.WorkerKey); !errors.Is(err, secretbox.ErrMasterKey) {
		t.Fatalf("migrated with another master key: %v", err)
	}
	if err := store.Migrate(ctx, url, storetest.MasterKey, secretbox.NewKey()); !errors.Is(err, secretbox.ErrWorkerKey) {
		t.Fatalf("migrated with another worker key: %v", err)
	}
	if err := store.Migrate(ctx, url, storetest.MasterKey, storetest.MasterKey); err == nil {
		t.Fatal("the master key was accepted as the worker key")
	}
	db, err := store.Open(ctx, storetest.ServingURL(t, url))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Keyring(ctx, secretbox.NewKey(), secretbox.AuditChain); !errors.Is(err, secretbox.ErrMasterKey) {
		t.Fatalf("data keys opened with another master key: %v", err)
	}
	if _, err := db.Keyring(ctx, storetest.MasterKey, secretbox.ConnectionKeys); !errors.Is(err, secretbox.ErrWorkerKey) {
		t.Fatalf("the web server's key opens the connection keys: %v", err)
	}
	var keys int
	if err := storetest.Admin(t, storetest.Open(t)).QueryRow(ctx, `SELECT count(*) FROM data_keys`).Scan(&keys); err != nil || keys != len(secretbox.Purposes) {
		t.Fatalf("%d data keys, %v", keys, err)
	}
}

// The login that serves must not be able to undo the database's own
// protections, so the server refuses to start with one that could.
func TestOwnerCannotServe(t *testing.T) {
	url := storetest.URL(t)
	if err := store.Migrate(ctx, url, storetest.MasterKey, storetest.WorkerKey); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Open(ctx, url); !errors.Is(err, store.ErrLogin) {
		t.Fatalf("a superuser may serve: %v", err)
	}
}

// Before there was a worker key, the master key wrapped the connection keys.
// Upgrading must keep them and take them out of the master key's reach.
func TestUpgradeToWorkerKey(t *testing.T) {
	db := storetest.Open(t)
	before := storetest.Keyring(t, db, secretbox.ConnectionKeys)
	wrapped, err := secretbox.WrapKey(storetest.MasterKey, secretbox.ConnectionKeys, before.Current, before.Key())
	if err != nil {
		t.Fatal(err)
	}
	admin := storetest.Admin(t, db)
	if _, err := admin.Exec(ctx, `UPDATE data_keys SET wrapped = $1 WHERE id = $2`, wrapped, before.Current); err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx, admin.Config().ConnString(), storetest.MasterKey, storetest.WorkerKey); err != nil {
		t.Fatal(err)
	}
	if after := storetest.Keyring(t, db, secretbox.ConnectionKeys); after.Current != before.Current || !bytes.Equal(after.Key(), before.Key()) {
		t.Error("the upgrade changed the connection key")
	}
	if _, err := db.Keyring(ctx, storetest.MasterKey, secretbox.ConnectionKeys); !errors.Is(err, secretbox.ErrWorkerKey) {
		t.Errorf("the master key still opens the connection keys: %v", err)
	}
}

// Replacing the outside keys must leave every data key, and so everything they
// protect, as it was.
func TestRotateKeys(t *testing.T) {
	url := storetest.URL(t)
	if err := store.Migrate(ctx, url, storetest.MasterKey, storetest.WorkerKey); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(ctx, storetest.ServingURL(t, url))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	keys := map[string][2][]byte{} // each purpose's old and new outside key
	nextMaster, nextWorker := secretbox.NewKey(), secretbox.NewKey()
	for _, purpose := range secretbox.MasterPurposes {
		keys[purpose] = [2][]byte{storetest.MasterKey, nextMaster}
	}
	for _, purpose := range secretbox.WorkerPurposes {
		keys[purpose] = [2][]byte{storetest.WorkerKey, nextWorker}
	}
	before := map[string]*secretbox.Keyring{}
	for purpose, k := range keys {
		if before[purpose], err = db.Keyring(ctx, k[0], purpose); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.RotateMasterKey(ctx, url, secretbox.NewKey(), nextMaster); !errors.Is(err, secretbox.ErrMasterKey) {
		t.Fatalf("rotated without the current master key: %v", err)
	}
	if _, err := store.RotateWorkerKey(ctx, url, storetest.MasterKey, nextWorker); !errors.Is(err, secretbox.ErrWorkerKey) {
		t.Fatalf("rotated without the current worker key: %v", err)
	}
	if n, err := store.RotateMasterKey(ctx, url, storetest.MasterKey, nextMaster); err != nil || n != len(secretbox.MasterPurposes) {
		t.Fatal(n, err)
	}
	if n, err := store.RotateWorkerKey(ctx, url, storetest.WorkerKey, nextWorker); err != nil || n != len(secretbox.WorkerPurposes) {
		t.Fatal(n, err)
	}
	for purpose, k := range keys {
		after, err := db.Keyring(ctx, k[1], purpose)
		if err != nil || after.Current != before[purpose].Current || !bytes.Equal(after.Key(), before[purpose].Key()) {
			t.Errorf("%s changed: %v", purpose, err)
		}
		if _, err := db.Keyring(ctx, k[0], purpose); err == nil {
			t.Errorf("the old key still opens %s", purpose)
		}
	}
	if err := store.Migrate(ctx, url, nextMaster, nextWorker); err != nil {
		t.Errorf("migrate with the new keys: %v", err)
	}
}

const insertApp = `WITH c AS (INSERT INTO connections (connector, name, config) VALUES ('entra', 'x', '{}') RETURNING id)
	INSERT INTO applications (connection_id, kind, external_id, app_id, display_name, source_call)
	SELECT id, 'app_registration', 'e', 'a', 'n', 'GET /applications' FROM c RETURNING id::text`

func TestTenantsAreIsolated(t *testing.T) {
	db := storetest.Open(t)
	var other, app string
	if err := storetest.Admin(t, db).QueryRow(ctx, `INSERT INTO tenants (name) VALUES ('Other') RETURNING id::text`).Scan(&other); err != nil {
		t.Fatal(err)
	}
	if err := db.InTenant(ctx, db.DefaultTenant, func(tx pgx.Tx) error { return tx.QueryRow(ctx, insertApp).Scan(&app) }); err != nil {
		t.Fatal(err)
	}
	try := func(sql string, args ...any) (rows int64, err error) {
		err = db.InTenant(ctx, other, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, sql, args...)
			rows = tag.RowsAffected()
			return err
		})
		return rows, err
	}
	for _, sql := range []string{`SELECT * FROM applications`, `SELECT * FROM connections`,
		`UPDATE applications SET display_name = 'stolen'`, `DELETE FROM connections`} {
		if n, err := try(sql); err != nil || n != 0 {
			t.Errorf("%s reached %d rows of another tenant (%v)", sql, n, err)
		}
	}
	if _, err := try(`INSERT INTO connections (tenant_id, connector, name, config) VALUES ($1, 'entra', 'y', '{}')`, db.DefaultTenant); err == nil {
		t.Error("wrote a row into another tenant")
	}
	if _, err := try(`INSERT INTO credentials (application_id, kind, external_id, source_call) VALUES ($1, 'client_secret', 'k', 'c')`, app); err == nil {
		t.Error("attached a credential to another tenant's application")
	}
	for _, sql := range []string{`ALTER TABLE users DISABLE ROW LEVEL SECURITY`, `UPDATE audit_events SET details = ''`,
		`DELETE FROM audit_events`, `ALTER TABLE audit_events DISABLE TRIGGER ALL`, `SELECT * FROM instance`,
		`RESET ROLE; ALTER TABLE users DISABLE ROW LEVEL SECURITY`, `SET ROLE postgres`, `UPDATE data_keys SET retired_at = now()`,
		`INSERT INTO data_keys (id, purpose, wrapped, kek_id) VALUES ('x', 'audit-chain', '', '')`, `CREATE TABLE x ()`} {
		if _, err := try(sql); err == nil {
			t.Errorf("the server's role may run: %s", sql)
		}
	}
	if err := db.InTenant(ctx, "", func(pgx.Tx) error { return nil }); err == nil {
		t.Error("a transaction without a tenant started")
	}
}

// New tables must be isolated too. The listed ones hold no organization's data.
func TestEveryTableIsIsolated(t *testing.T) {
	db := storetest.Open(t)
	rows, err := storetest.Admin(t, db).Query(ctx, `SELECT relname FROM pg_class c
		WHERE relkind = 'r' AND relnamespace = 'public'::regnamespace
		AND relname NOT IN ('tenants', 'instance', 'schema_migrations', 'data_keys')
		AND NOT (relrowsecurity AND relforcerowsecurity
			AND EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = c.oid)
			AND EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = c.oid AND attname = 'tenant_id' AND attnotnull))`)
	if err != nil {
		t.Fatal(err)
	}
	open, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(open) > 0 {
		t.Fatalf("tables without tenant isolation: %v (%v)", open, err)
	}
}

// The database itself refuses to call a link confirmed without a person.
func TestConfirmedDependencyNeedsPerson(t *testing.T) {
	db := storetest.Open(t)
	insert := func(status string) error {
		return db.InTenant(ctx, db.DefaultTenant, func(tx pgx.Tx) error {
			var app string
			if err := tx.QueryRow(ctx, insertApp).Scan(&app); err != nil {
				t.Fatal(err)
			}
			_, err := tx.Exec(ctx, `INSERT INTO dependencies (application_id, kind, name, origin, status, evidence)
				VALUES ($1, 'other', 'n', 'discovered', $2, 'e')`, app, status)
			return err
		})
	}
	if err := insert("confirmed"); err == nil {
		t.Error("a link was confirmed without a person")
	}
	if err := insert("inferred"); err != nil {
		t.Error(err)
	}
}

// A hosted database often gives out users without special rights. An ordinary
// owner must be able to migrate, and must not be able to serve.
func TestOrdinaryDatabaseUsers(t *testing.T) {
	storetest.Open(t) // makes sure that the shared roles exist
	address := storetest.URL(t)
	admin, err := pgx.Connect(ctx, address)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	u, _ := url.Parse(address)
	name := "u_" + u.Path[1:]
	if _, err := admin.Exec(ctx, fmt.Sprintf(`CREATE ROLE %[1]s LOGIN PASSWORD 'x'; GRANT CREATE ON SCHEMA public TO %[1]s`, name)); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := admin.Exec(ctx, fmt.Sprintf(`DROP OWNED BY %[1]s CASCADE; DROP ROLE %[1]s`, name)); err != nil {
			t.Error(err)
		}
	}()
	u.User = url.UserPassword(name, "x")
	if err := store.Migrate(ctx, u.String(), storetest.MasterKey, storetest.WorkerKey); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Open(ctx, u.String()); !errors.Is(err, store.ErrLogin) {
		t.Fatalf("the owner of the tables may serve: %v", err)
	}
	db, err := store.Open(ctx, storetest.ServingURL(t, address))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.InTenant(ctx, db.DefaultTenant, func(tx pgx.Tx) error { return tx.QueryRow(ctx, insertApp).Scan(new(string)) }); err != nil {
		t.Error(err)
	}
}
