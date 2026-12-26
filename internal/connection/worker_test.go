package connection

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/auth"
	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/connector/demo"
	"github.com/tkingovr/keyphoenix/internal/secretbox"
	"github.com/tkingovr/keyphoenix/internal/store/storetest"
)

// certified is a connector that signs in with a certificate and answers as told.
type certified struct{ check func(ctx context.Context) }

func (certified) Describe() connector.Descriptor {
	d := demo.Connector{}.Describe()
	d.ID, d.Name, d.UsesCertificate = "certified", "Certified", true
	for i := range d.Capabilities {
		d.Capabilities[i].Level, d.Capabilities[i].Reason = connector.Unavailable, "test"
	}
	return d
}

func (c certified) Check(ctx context.Context, t connector.Target) []connector.Check {
	if c.check != nil {
		c.check(ctx)
	}
	outcome := connector.Passed
	if t.Identity == nil || ctx.Err() != nil {
		outcome = connector.Failed
	}
	return []connector.Check{{ID: "sign_in", Name: "Sign in", Purpose: "p", Required: true, Outcome: outcome, Detail: "d"}}
}

func TestWorker(t *testing.T) {
	ctx := context.Background()
	db := storetest.Open(t)
	admin := storetest.Admin(t, db)
	log, err := audit.New(db, storetest.Keyring(t, db, secretbox.AuditChain), storetest.Keyring(t, db, secretbox.AuditCheckpoints))
	if err != nil {
		t.Fatal(err)
	}
	c := &certified{}
	registry, err := connector.NewRegistry(c)
	if err != nil {
		t.Fatal(err)
	}
	s := New(db, log, registry)
	s.patience = 200 * time.Millisecond
	w, err := NewWorker(db, log, storetest.Keyring(t, db, secretbox.ConnectionKeys), registry)
	if err != nil {
		t.Fatal(err)
	}
	p := &auth.Principal{Tenant: db.DefaultTenant, User: auth.User{ID: "u", Username: "ann", Role: "admin"}}
	next := func(ctx context.Context) {
		t.Helper()
		if ran, err := w.RunNext(ctx); !ran || err != nil {
			t.Fatal(ran, err)
		}
	}
	count := func(sql string) (n int) {
		t.Helper()
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM `+sql).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Without a worker the connection is kept, and its certificate follows later.
	id, err := s.Create(ctx, p, "certified", "c", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Check(ctx, p, id); !errors.Is(err, ErrBusy) {
		t.Errorf("test before the certificate exists: %v", err)
	}
	next(ctx)
	if got, err := s.Get(ctx, p, id); err != nil || len(got.Certificates) != 1 || got.Certificates[0].State != "active" {
		t.Fatalf("connection %+v, %v", got, err)
	}

	// Anything else is withdrawn, so that it does not happen long after it was asked.
	if _, err := s.Check(ctx, p, id); !errors.Is(err, ErrWorker) {
		t.Errorf("test without a worker: %v", err)
	}
	if ran, err := w.RunNext(ctx); ran || err != nil {
		t.Errorf("a withdrawn job ran (%v)", err)
	}

	s.patience = 10 * time.Second
	ask := func() chan error {
		result := make(chan error, 1)
		go func() { _, err := s.Check(ctx, p, id); result <- err }()
		for count(`connection_jobs WHERE started_at IS NULL`) == 0 {
			time.Sleep(10 * time.Millisecond)
		}
		return result
	}
	result := ask()
	next(ctx)
	if err := <-result; err != nil || count(`connection_checks WHERE status = 'connected'`) != 1 {
		t.Errorf("test: %v", err)
	}

	wants := func(name, text string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), text) {
			t.Errorf("%s: %v", name, err)
		}
	}
	c.check = func(context.Context) { panic("CANARY") }
	result = ask()
	next(ctx)
	wants("crash", problemUnknown, <-result)

	stopping, cancel := context.WithCancel(ctx)
	c.check = func(context.Context) { cancel() }
	result = ask()
	next(stopping)
	wants("shutdown", problemShutdown, <-result)

	// A worker that lost its job saves nothing.
	c.check = func(context.Context) {
		if _, err := admin.Exec(ctx, `UPDATE connection_jobs SET started_at = now() - interval '4 minutes' WHERE finished_at IS NULL`); err != nil {
			t.Error(err)
		}
		if ran, err := w.RunNext(ctx); ran || err != nil {
			t.Error(ran, err)
		}
	}
	result = ask()
	next(ctx)
	wants("stale", problemStale, <-result)
	if n := count(`connection_checks`); n != 1 {
		t.Errorf("%d results, want 1", n)
	}

	// The person who asked is recorded by the web server, the result by the worker.
	if n := count(`audit_events WHERE action = 'connection.test_requested' AND actor_name = 'ann'`); n != 5 {
		t.Errorf("%d requests in the audit log", n)
	}
	if n := count(`audit_events WHERE action = 'connection.tested' AND actor_type = 'system'`); n != 1 {
		t.Errorf("%d results in the audit log", n)
	}
	if rep, err := log.Verify(ctx, db.DefaultTenant, nil); err != nil || !rep.Intact {
		t.Errorf("audit log: %+v %v", rep, err)
	}
}
