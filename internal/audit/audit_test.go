package audit_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/store/storetest"
)

var (
	ctx    = context.Background()
	tenant string
)

func open(t *testing.T) (*audit.Log, *pgxpool.Pool) {
	db := storetest.Open(t)
	l, err := audit.New(db, storetest.MasterKey)
	if err != nil {
		t.Fatal(err)
	}
	tenant = db.DefaultTenant
	return l, storetest.Admin(t, db)
}

func write(t *testing.T, l *audit.Log, n int) {
	t.Helper()
	for range n {
		if err := l.Write(ctx, tenant, audit.Event{Category: "user", Action: "user.created", Outcome: audit.Success, Actor: audit.System,
			Details: map[string]any{"role": "viewer"}}); err != nil {
			t.Fatal(err)
		}
	}
}

// tamper changes the log the way someone with full database control could.
func tamper(t *testing.T, pool *pgxpool.Pool, sql string) {
	t.Helper()
	for _, s := range []string{`ALTER TABLE audit_events DISABLE TRIGGER ALL`, sql, `ALTER TABLE audit_events ENABLE TRIGGER ALL`} {
		if _, err := pool.Exec(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	cases := []struct {
		name, sql string
		problem   int64
	}{
		{"untouched", `SELECT 1`, 0},
		{"changed detail", `UPDATE audit_events SET details = '{"role":"admin"}' WHERE seq = 3`, 3},
		{"changed actor", `UPDATE audit_events SET actor_name = 'Mallory' WHERE seq = 3`, 3},
		{"changed time", `UPDATE audit_events SET at = at + interval '1 microsecond' WHERE seq = 3`, 3},
		{"moved field boundary", `UPDATE audit_events SET category = 'use', action = 'ruser.created' WHERE seq = 3`, 3},
		{"moved to another tenant", `INSERT INTO tenants (id, name) VALUES ('00000000-0000-4000-8000-000000000001', 'x'); UPDATE audit_events SET tenant_id = '00000000-0000-4000-8000-000000000001' WHERE seq = 3`, 3},
		{"deleted middle entry", `DELETE FROM audit_events WHERE seq = 3`, 3},
		{"deleted first entry", `DELETE FROM audit_events WHERE seq = 1`, 1},
		{"renumbered after deletion", `DELETE FROM audit_events WHERE seq = 3; UPDATE audit_events SET seq = seq - 1 WHERE seq > 3`, 3},
		{"deleted newest entries", `DELETE FROM audit_events WHERE seq > 3`, 4},
		{"deleted everything", `DELETE FROM audit_events`, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l, pool := open(t)
			write(t, l, 5)
			cp, err := l.Checkpoint(ctx, tenant)
			if err != nil {
				t.Fatal(err)
			}
			tamper(t, pool, tc.sql)
			rep, err := l.Verify(ctx, tenant, []audit.Checkpoint{cp})
			if err != nil {
				t.Fatal(err)
			}
			if rep.ProblemSeq != tc.problem || rep.Intact != (tc.problem == 0) {
				t.Fatalf("report %+v, want problem at %d", rep, tc.problem)
			}
		})
	}
}

// The trigger stops even the owner of the tables from editing by accident.
func TestDatabaseRefusesEdits(t *testing.T) {
	l, pool := open(t)
	write(t, l, 1)
	for _, sql := range []string{`UPDATE audit_events SET details = '{}'`, `DELETE FROM audit_events`, `TRUNCATE audit_events`} {
		if _, err := pool.Exec(ctx, sql); err == nil {
			t.Errorf("%s succeeded", sql)
		}
	}
}

func TestConcurrentWritesKeepOneChain(t *testing.T) {
	l, _ := open(t)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { write(t, l, 10) })
	}
	wg.Wait()
	rep, err := l.Verify(ctx, tenant, nil)
	if err != nil || !rep.Intact || rep.Events != 80 {
		t.Fatalf("report %+v, %v", rep, err)
	}
}

func TestSecretsAreRedacted(t *testing.T) {
	l, _ := open(t)
	err := l.Write(ctx, tenant, audit.Event{Category: "user", Action: "x", Outcome: audit.Success, Actor: audit.System, Details: map[string]any{
		"client_secret": "canary-1",
		"nested":        []any{map[string]any{"hint": "canary-2"}},
		"message":       "sent eyJhbGciOiJSUzI1NiJ9.canary-3.sig",
		"secrets":       []any{"canary-4"},
		"credentials":   map[string]any{"token": map[string]any{"value": "canary-5"}},
		"note":          "pasted abc8Q~" + "canary-6_abcdefghijklmnopqrstuv here",
		"kept":          "visible",
	}})
	if err != nil {
		t.Fatal(err)
	}
	events, err := l.List(ctx, tenant, 0, 10)
	if err != nil || len(events) != 1 {
		t.Fatal(events, err)
	}
	b, _ := json.Marshal(events)
	if strings.Contains(string(b), "canary") || !strings.Contains(string(b), "visible") {
		t.Fatalf("details: %s", events[0].Details)
	}
}

func TestParseCheckpoints(t *testing.T) {
	l, _ := open(t)
	write(t, l, 2)
	cp, _ := l.Checkpoint(ctx, tenant)
	line, _ := json.Marshal(cp)
	got, err := audit.ParseCheckpoints(string(line) + "\n\n" + string(line) + "\n")
	if err != nil || len(got) != 2 || got[0].Hash != cp.Hash {
		t.Fatal(got, err)
	}
	if _, err := audit.ParseCheckpoints("{}"); err == nil {
		t.Error("empty object accepted")
	}
}
