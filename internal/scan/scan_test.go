package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/connection"
	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/connector/demo"
	"github.com/tkingovr/keyphoenix/internal/secretbox"
	"github.com/tkingovr/keyphoenix/internal/store"
	"github.com/tkingovr/keyphoenix/internal/store/storetest"
)

var ctx = context.Background()

// scripted is a connector whose answers a test decides.
type scripted struct {
	apps     []connector.Application
	gaps     []connector.Gap
	err      error
	broken   bool // the connection test fails
	discover func(ctx context.Context, emit func(connector.Application) error) ([]connector.Gap, error)
}

func (*scripted) Describe() connector.Descriptor {
	d := demo.Connector{}.Describe()
	d.ID, d.Name, d.Demonstration = "scripted", "Scripted", false
	return d
}

func (s *scripted) Check(context.Context, connector.Target) []connector.Check {
	c := connector.Check{ID: "sign_in", Name: "Sign in", Purpose: "p", Required: true, Outcome: connector.Passed, Detail: "ok"}
	if s.broken {
		c.Outcome, c.Detail = connector.Failed, "It can change things."
	}
	return []connector.Check{c}
}

func (s *scripted) Discover(ctx context.Context, _ connector.Target, emit func(connector.Application) error) ([]connector.Gap, error) {
	if s.discover != nil {
		return s.discover(ctx, emit)
	}
	for _, a := range s.apps {
		if err := emit(a); err != nil {
			return nil, err
		}
	}
	return s.gaps, s.err
}

type env struct {
	t          *testing.T
	db         *store.DB
	admin      *pgxpool.Pool
	log        *audit.Log
	service    *Service
	runner     *Runner
	connector  *scripted
	connection string
}

func start(t *testing.T, connectorID string) *env {
	t.Helper()
	db := storetest.Open(t)
	log, err := audit.New(db, storetest.Keyring(t, db, secretbox.AuditChain), storetest.Keyring(t, db, secretbox.AuditCheckpoints))
	if err != nil {
		t.Fatal(err)
	}
	c := &scripted{}
	registry, err := connector.NewRegistry(c, demo.Connector{})
	if err != nil {
		t.Fatal(err)
	}
	connections, err := connection.NewWorker(db, log, storetest.Keyring(t, db, secretbox.ConnectionKeys), registry)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, db: db, admin: storetest.Admin(t, db), log: log, connector: c,
		service: New(db, log, registry), runner: NewRunner(db, log, registry, connections)}
	e.connection = e.connect(db.DefaultTenant, connectorID)
	return e
}

func (e *env) connect(tenant, connectorID string) string {
	return e.text(`INSERT INTO connections (tenant_id, connector, name, config) VALUES ($1, $2, 'c', '{}') RETURNING id::text`, tenant, connectorID)
}

// text runs a query without restrictions and returns its one value.
func (e *env) text(sql string, args ...any) (out string) {
	e.t.Helper()
	var v any
	if err := e.admin.QueryRow(ctx, sql, args...).Scan(&v); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
	return fmt.Sprint(v)
}

func (e *env) want(want, sql string, args ...any) {
	e.t.Helper()
	if got := e.text(sql, args...); got != want {
		e.t.Errorf("%s\n got %s\nwant %s", sql, got, want)
	}
}

func (e *env) request() Scan {
	e.t.Helper()
	s, err := e.service.Request(ctx, e.db.DefaultTenant, audit.System, e.connection)
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

func (e *env) last() Scan {
	e.t.Helper()
	list, err := e.service.List(ctx, e.db.DefaultTenant, e.connection, 1)
	if err != nil || len(list) != 1 {
		e.t.Fatal(list, err)
	}
	return list[0]
}

// scan carries out one scan and checks how it ended.
func (e *env) scan(want Status) Scan {
	e.t.Helper()
	e.request()
	if ran, err := e.runner.RunNext(ctx); err != nil || !ran {
		e.t.Fatal(ran, err)
	}
	s := e.last()
	if s.Status != want {
		problem := ""
		if s.Problem != nil {
			problem = *s.Problem
		}
		e.t.Fatalf("the scan is %s, want %s (%s)", s.Status, want, problem)
	}
	return s
}

// events returns the actions in a category, oldest first, with their details.
func (e *env) events(category string) (actions []string, details []string) {
	e.t.Helper()
	rows, err := e.admin.Query(ctx, `SELECT action, details FROM audit_events WHERE category = $1 ORDER BY seq`, category)
	if err != nil {
		e.t.Fatal(err)
	}
	var a, d string
	if _, err := pgx.ForEachRow(rows, []any{&a, &d}, func() error {
		actions, details = append(actions, a), append(details, d)
		return nil
	}); err != nil {
		e.t.Fatal(err)
	}
	return actions, details
}

func app(id string, credentials ...connector.Credential) connector.Application {
	return connector.Application{Kind: "app_registration", ExternalID: id, AppID: "client-" + id, DisplayName: "App " + id, SourceCall: "GET /applications", Credentials: credentials}
}

var expiry = time.Date(2027, 3, 1, 12, 0, 0, 123456789, time.UTC)

func secret(id string) connector.Credential {
	return connector.Credential{Kind: connector.ClientSecret, ExternalID: id, DisplayName: "nightly", ExpiresAt: expiry, SourceCall: "GET /applications"}
}

func TestDemonstrationFillsTheInventory(t *testing.T) {
	e := start(t, "demo")
	s := e.scan(Completed)
	if want := (Counts{Applications: 5, Credentials: 6, New: 6}); s.Counts != want {
		t.Errorf("counts %+v, want %+v", s.Counts, want)
	}
	if s.StartedAt == nil || s.FinishedAt == nil || len(s.Gaps) != 0 {
		t.Errorf("scan %+v", s)
	}
	e.want("4", `SELECT count(*) FROM application_owners`)
	e.want("1", `SELECT count(DISTINCT external_id) FROM application_owners WHERE display_name IS NULL`)
	e.want("0", `SELECT count(*) FROM dependencies WHERE status <> 'inferred' OR origin <> 'discovered'`)
	// A link whose other side is known leads to that record; the other stays a name.
	e.want("Payroll export (demo)", `SELECT t.display_name FROM dependencies d JOIN applications t ON t.id = d.target_application_id`)
	e.want("Finance reports (demo)", `SELECT name FROM dependencies WHERE target_application_id IS NULL`)
	e.want("demo-cred-5", `SELECT external_id FROM credentials WHERE signing`)
	e.want("0", `SELECT count(*) FROM credentials WHERE kind <> 'saml_signing_certificate' AND signing IS NOT NULL`)

	all := `SELECT md5(string_agg(x, ',' ORDER BY x)) FROM (
		SELECT id::text || first_seen_at x FROM applications UNION ALL SELECT id::text || first_seen_at FROM credentials
		UNION ALL SELECT id::text FROM application_owners UNION ALL SELECT id::text FROM dependencies) r`
	before := e.text(all)
	s = e.scan(Completed)
	if want := (Counts{Applications: 5, Credentials: 6}); s.Counts != want {
		t.Errorf("a second scan of the same data counts %+v, want %+v", s.Counts, want)
	}
	e.want(before, all)
	e.want("0", `SELECT count(*) FROM credentials c, scans s WHERE s.id = $1 AND (c.last_scan_id <> s.id OR c.last_seen_at < s.started_at)`, s.ID)

	actions, _ := e.events("discovery")
	if want := []string{"scan.requested", "scan.finished", "scan.requested", "scan.finished"}; !slices.Equal(actions, want) {
		t.Errorf("audit log: %v", actions)
	}
	if actions, _ := e.events("credential"); len(actions) != 0 {
		t.Errorf("the first scan filled the audit log: %v", actions)
	}
	if rep, err := e.log.Verify(ctx, e.db.DefaultTenant, nil); err != nil || !rep.Intact {
		t.Errorf("audit log: %+v %v", rep, err)
	}
}

func TestChangesBetweenScans(t *testing.T) {
	e := start(t, "scripted")
	missing := `SELECT coalesce(string_agg(external_id, ',' ORDER BY external_id), '') FROM (
		SELECT external_id, missing_since FROM credentials UNION ALL SELECT external_id, missing_since FROM applications) r WHERE missing_since IS NOT NULL`
	e.connector.apps = []connector.Application{app("a", secret("k1"), secret("k2")), app("b", secret("k3"))}
	e.scan(Completed)

	later := secret("k1")
	later.ExpiresAt = expiry.AddDate(1, 0, 0)
	e.connector.apps = []connector.Application{app("a", later, secret("k4"))}

	// A scan with a gap, or one that stops, proves nothing about what it did not see.
	e.connector.gaps = []connector.Gap{{Call: "GET /applications", Reason: "Page 2 did not load."}}
	if s := e.scan(Partial); s.Counts != (Counts{Applications: 1, Credentials: 2, New: 1, Changed: 1, Gaps: 1}) || s.Gaps[0].Reason != "Page 2 did not load." {
		t.Errorf("partial scan: %+v", s)
	}
	e.want("", missing)
	e.connector.gaps, e.connector.err = nil, &connector.Failure{Reason: "Microsoft is busy."}
	if s := e.scan(Failed); *s.Problem != "Microsoft is busy." {
		t.Errorf("problem %q", *s.Problem)
	}
	e.want("", missing)

	e.connector.err = nil
	if s := e.scan(Completed); s.Counts != (Counts{Applications: 1, Credentials: 2, Missing: 2}) {
		t.Errorf("complete scan: %+v", s.Counts)
	}
	e.want("b,k2,k3", missing)

	// Losing access can look like an empty tenant.
	apps := e.connector.apps
	e.connector.apps = nil
	if s := e.scan(Partial); len(s.Gaps) != 1 || s.Counts.Missing != 0 {
		t.Errorf("empty scan: %+v", s)
	}
	e.want("b,k2,k3", missing)

	e.connector.apps = append(apps, app("b", secret("k3")))
	if s := e.scan(Completed); s.Counts != (Counts{Applications: 2, Credentials: 3, Returned: 1}) {
		t.Errorf("after a return: %+v", s.Counts)
	}
	e.want("k2", missing)

	actions, details := e.events("credential")
	if want := []string{"credential.changed", "credential.found", "credential.missing", "credential.missing", "credential.returned"}; !slices.Equal(actions, want) {
		t.Fatalf("audit log: %v", actions)
	}
	var changed struct{ Before, Now map[string]any }
	if err := json.Unmarshal([]byte(details[0]), &changed); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(changed) != "{map[expires_at:2027-03-01T12:00:00.123456Z] map[expires_at:2028-03-01T12:00:00.123456Z]}" {
		t.Errorf("the change was recorded as %v", changed)
	}
}

// What people entered or confirmed outlives any scan.
func TestPeoplesEntriesStay(t *testing.T) {
	e := start(t, "scripted")
	a := app("a")
	a.Owners = []connector.Owner{{ExternalID: "o1", DisplayName: "One", SourceCall: "c"}, {ExternalID: "o2", SourceCall: "c"}}
	a.Dependencies = []connector.Dependency{{Kind: "other", Name: "confirmed", Evidence: "first"}, {Kind: "other", Name: "inferred", Evidence: "first"},
		{Kind: "service_principal", Name: "old name", TargetID: "t", Evidence: "first"}}
	e.connector.apps = []connector.Application{a}
	e.scan(Completed)
	id := e.text(`SELECT id::text FROM applications`)
	user := e.text(`INSERT INTO users (tenant_id, username, display_name, role, password_hash) VALUES ($1, 'ann', 'Ann', 'admin', 'x') RETURNING id::text`, e.db.DefaultTenant)
	for _, sql := range []string{
		`UPDATE dependencies SET status = 'confirmed', confirmed_by = '` + user + `', confirmed_at = now() WHERE name = 'confirmed'`,
		`INSERT INTO dependencies (tenant_id, application_id, kind, name, origin, evidence) SELECT tenant_id, id, 'other', 'by hand', 'manual', 'Ann knows' FROM applications`,
		`INSERT INTO application_owners (tenant_id, application_id, origin, external_id, display_name) SELECT tenant_id, id, 'manual', 'o3', 'By hand' FROM applications`,
		`UPDATE applications SET environment = 'production'`,
	} {
		if _, err := e.admin.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	names := `SELECT string_agg(name || ':' || evidence, ',' ORDER BY name) FROM dependencies`
	owners := `SELECT string_agg(external_id || ':' || coalesce(display_name, '?'), ',' ORDER BY external_id) FROM application_owners`

	a.Owners = []connector.Owner{{ExternalID: "o3", DisplayName: "From the provider", SourceCall: "c"}}
	a.Dependencies = []connector.Dependency{{Kind: "other", Name: "confirmed", Evidence: "second"}, {Kind: "service_principal", Name: "new name", TargetID: "t", Evidence: "second"}}
	e.connector.apps = []connector.Application{a}
	e.scan(Completed)
	e.want("by hand:Ann knows,confirmed:first,new name:second", names)
	e.want("o3:By hand", owners)

	a.Dependencies = nil
	e.connector.apps = []connector.Application{a}
	e.scan(Completed)
	e.want("by hand:Ann knows,confirmed:first", names)
	e.want(id+" production", `SELECT id::text || ' ' || environment FROM applications`)
}

// Anyone who can register an application chooses its name.
func TestHostileText(t *testing.T) {
	const pasted = "abc8Q~THISisWHATanENTRAsecretLOOKSlike1234"
	e := start(t, "scripted")
	k := secret("k")
	k.DisplayName = pasted
	a := app("a", k)
	a.DisplayName = "nul\x00 bad\xff " + strings.Repeat("é", 3000)
	a.Attributes = map[string]string{"n\x00te": "\x00"}
	a.Dependencies = []connector.Dependency{{Kind: "other", Name: strings.Repeat("𝕏", 3000), Evidence: "\x00"}}
	e.connector.apps = []connector.Application{a, app("b", secret("k2"))}
	e.connector.gaps = slices.Repeat([]connector.Gap{{Call: "c\x00", Reason: pasted}}, MaxGaps+5)
	if s := e.scan(Partial); s.Counts.Applications != 2 || s.Counts.Gaps != MaxGaps+5 || len(s.Gaps) != MaxGaps {
		t.Errorf("scan %+v with %d gaps", s.Counts, len(s.Gaps))
	}
	e.want("500", `SELECT length(display_name) FROM applications WHERE external_id = 'a'`)
	e.want("true", `SELECT starts_with(display_name, 'nul� bad� é') FROM applications WHERE external_id = 'a'`)
	e.want("[redacted]", `SELECT display_name FROM credentials WHERE external_id = 'k'`)
	e.want("0", `SELECT count(*) FROM audit_events WHERE details LIKE '%' || $1 || '%'`, pasted)
	e.want("0", `SELECT count(*) FROM scans WHERE gaps::text LIKE '%' || $1 || '%'`, pasted)
}

func TestManyApplications(t *testing.T) {
	e := start(t, "scripted")
	n := 2*batchSize + 7
	for i := range n {
		e.connector.apps = append(e.connector.apps, app(fmt.Sprint(i), secret("k")))
	}
	// Paging can show an application twice when the list changes meanwhile.
	e.connector.apps = append(e.connector.apps, e.connector.apps[0])
	if s := e.scan(Completed); s.Counts != (Counts{Applications: n, Credentials: n, New: n}) {
		t.Errorf("counts %+v", s.Counts)
	}
}

func TestScansThatFail(t *testing.T) {
	e := start(t, "scripted")
	good, bad := app("good", secret("k")), app("bad")
	bad.Kind = "nonsense"
	type emitter = func(connector.Application) error
	for _, tc := range []struct {
		name     string
		problem  string
		set      func(r *Runner)
		discover func(ctx context.Context, emit emitter) ([]connector.Gap, error)
		cancel   bool
	}{
		{name: "test failed", problem: "The connection test failed, so nothing was read. Sign in: It can change things.",
			set:      func(*Runner) { e.connector.broken = true },
			discover: func(context.Context, emitter) ([]connector.Gap, error) { t.Error("scanned anyway"); return nil, nil }},
		{name: "unexplained error", problem: problemUnknown,
			discover: func(context.Context, emitter) ([]connector.Gap, error) { return nil, errors.New("CANARY") }},
		{name: "crash", problem: problemUnknown,
			discover: func(context.Context, emitter) ([]connector.Gap, error) { panic("CANARY") }},
		{name: "invalid record, hidden by the connector", problem: problemUnknown,
			discover: func(_ context.Context, emit emitter) ([]connector.Gap, error) {
				_ = emit(good)
				_ = emit(bad)
				return nil, nil
			}},
		{name: "timeout, hidden by the connector", problem: problemTimeout,
			set: func(r *Runner) { r.limit = 200 * time.Millisecond },
			discover: func(ctx context.Context, emit emitter) ([]connector.Gap, error) {
				_ = emit(good)
				<-ctx.Done()
				return nil, nil
			}},
		{name: "shutdown", problem: problemShutdown, cancel: true,
			discover: func(ctx context.Context, _ emitter) ([]connector.Gap, error) { <-ctx.Done(); return nil, ctx.Err() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := *e.runner
			e.connector.broken, e.connector.discover = false, tc.discover
			if tc.set != nil {
				tc.set(&r)
			}
			e.request()
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			if tc.cancel {
				time.AfterFunc(200*time.Millisecond, cancel)
			}
			if _, err := r.RunNext(ctx); err != nil {
				t.Fatal(err)
			}
			if s := e.last(); s.Status != Failed || *s.Problem != tc.problem {
				t.Errorf("%s: %q", s.Status, *s.Problem)
			}
		})
	}
	// What was read before a failure is true, and was saved.
	e.want("good", `SELECT string_agg(external_id, ',') FROM applications`)
	e.want("0", `SELECT count(*) FROM audit_events WHERE details LIKE '%CANARY%'`)
}

// A runner that lost its scan must not write any more.
func TestLostScan(t *testing.T) {
	for name, tc := range map[string]struct {
		sql  string
		left string
	}{
		"given up as stale":  {`UPDATE scans SET status = 'failed', finished_at = now(), heartbeat_at = NULL, problem = 'stale'`, "1"},
		"connection removed": {`DELETE FROM connections`, "0"},
	} {
		t.Run(name, func(t *testing.T) {
			e := start(t, "scripted")
			e.runner.beat = 20 * time.Millisecond
			e.connector.discover = func(ctx context.Context, emit func(connector.Application) error) ([]connector.Gap, error) {
				if _, err := e.admin.Exec(ctx, tc.sql); err != nil {
					t.Error(err)
				}
				select {
				case <-ctx.Done(): // the heartbeat noticed
				case <-time.After(10 * time.Second):
					t.Error("the scan carried on")
				}
				return nil, emit(app("late"))
			}
			e.request()
			if _, err := e.runner.RunNext(ctx); err != nil {
				t.Fatal(err)
			}
			e.want("0", `SELECT count(*) FROM applications`)
			e.want(tc.left, `SELECT count(*) FROM scans`)
			if actions, _ := e.events("discovery"); slices.Contains(actions, "scan.finished") {
				t.Error("the lost scan was recorded as finished")
			}

			// Without a heartbeat in between, saving notices it too.
			w := &writer{db: e.db, log: e.log, job: job{tenant: e.db.DefaultTenant, id: "00000000-0000-4000-8000-000000000000", connectionID: e.connection}}
			_ = w.add(ctx, app("late"))
			if w.flush(ctx); !errors.Is(w.err, errGone) {
				t.Errorf("saving for a lost scan: %v", w.err)
			}
		})
	}
}

func TestQueue(t *testing.T) {
	e := start(t, "scripted")
	if ran, err := e.runner.RunNext(ctx); ran || err != nil {
		t.Fatal("ran without a request", err)
	}
	e.request()
	if _, err := e.service.Request(ctx, e.db.DefaultTenant, audit.System, e.connection); !errors.Is(err, ErrActive) {
		t.Errorf("second request: %v", err)
	}
	if _, err := e.service.Request(ctx, e.db.DefaultTenant, audit.System, "nonsense"); !errors.Is(err, connection.ErrNotFound) {
		t.Errorf("unknown connection: %v", err)
	}

	// Several runners share the queue, and each scan runs once.
	var runs atomic.Int32
	e.connector.discover = func(context.Context, func(connector.Application) error) ([]connector.Gap, error) {
		runs.Add(1)
		return nil, nil
	}
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			if _, err := e.runner.RunNext(ctx); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if runs.Load() != 1 {
		t.Errorf("one request ran %d times", runs.Load())
	}

	// A scan whose runner died is given up, so the connection can be scanned again.
	s := e.request()
	if _, err := e.admin.Exec(ctx, `UPDATE scans SET status = 'running', started_at = now(), heartbeat_at = now() - interval '4 minutes' WHERE id = $1`, s.ID); err != nil {
		t.Fatal(err)
	}
	if ran, err := e.runner.RunNext(ctx); ran || err != nil || e.last().Status != Running {
		t.Error("a scan that may still be alive was given up", err)
	}
	if _, err := e.admin.Exec(ctx, `UPDATE scans SET heartbeat_at = now() - interval '6 minutes' WHERE id = $1`, s.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.runner.RunNext(ctx); err != nil {
		t.Fatal(err)
	}
	if s := e.last(); s.Status != Failed || *s.Problem != problemStale {
		t.Errorf("dead scan: %+v", s)
	}
	e.scan(Completed)
}

// The runner serves every tenant and keeps their records apart.
func TestTenants(t *testing.T) {
	e := start(t, "demo")
	other := e.text(`INSERT INTO tenants (name) VALUES ('Other') RETURNING id::text`)
	theirs := e.connect(other, "scripted")
	e.connector.apps = []connector.Application{app("theirs", secret("k"))}
	e.request()
	if _, err := e.service.Request(ctx, e.db.DefaultTenant, audit.System, theirs); !errors.Is(err, connection.ErrNotFound) {
		t.Errorf("scanned another tenant's connection: %v", err)
	}
	if _, err := e.service.List(ctx, e.db.DefaultTenant, theirs, 1); !errors.Is(err, connection.ErrNotFound) {
		t.Errorf("listed another tenant's scans: %v", err)
	}
	if _, err := e.service.Request(ctx, other, audit.System, theirs); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if ran, err := e.runner.RunNext(ctx); !ran || err != nil {
			t.Fatal(ran, err)
		}
	}
	e.want("theirs", `SELECT string_agg(external_id, ',') FROM applications WHERE tenant_id = $1`, other)
	e.want("5", `SELECT count(*) FROM applications WHERE tenant_id = $1`, e.db.DefaultTenant)
}

// Run picks up a request by itself and returns when told to stop.
func TestRun(t *testing.T) {
	e := start(t, "demo")
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); e.runner.Run(runCtx) }()
	e.request()
	for deadline := time.Now().Add(15 * time.Second); e.last().Status != Completed; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("nothing ran the scan")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop")
	}
}
