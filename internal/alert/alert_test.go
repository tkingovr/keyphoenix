package alert

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/auth"
	"github.com/tkingovr/keyphoenix/internal/config"
	"github.com/tkingovr/keyphoenix/internal/connection"
	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/connector/demo"
	"github.com/tkingovr/keyphoenix/internal/connector/entra"
	"github.com/tkingovr/keyphoenix/internal/scan"
	"github.com/tkingovr/keyphoenix/internal/secretbox"
	"github.com/tkingovr/keyphoenix/internal/store"
	"github.com/tkingovr/keyphoenix/internal/store/storetest"
)

var ctx = context.Background()

const day = 24 * time.Hour

type env struct {
	t        *testing.T
	db       *store.DB
	admin    *pgxpool.Pool
	service  *Service
	worker   *Worker
	runner   *scan.Runner
	person   *auth.Principal
	clock    time.Time
	hook     *receiver
	conn     string
	app      string
	registry *connector.Registry
}

// checkOnly is a connector that can test its connection but cannot scan.
type checkOnly struct{ connector.Connector }

func (c checkOnly) Describe() connector.Descriptor {
	d := c.Connector.Describe()
	d.ID = "check-only"
	for i := range d.Capabilities {
		d.Capabilities[i].Level, d.Capabilities[i].Reason = connector.Unavailable, "Made for a test."
	}
	return d
}

// receiver is a webhook receiver that records what arrives.
type receiver struct {
	*httptest.Server
	mu     sync.Mutex
	status int
	got    []received
}

type received struct {
	header http.Header
	body   []byte
	data   payload
}

func (r *receiver) take() []received {
	r.mu.Lock()
	defer r.mu.Unlock()
	got := r.got
	r.got = nil
	return got
}

func (r *receiver) answer(status int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.status = status
}

func newReceiver(t *testing.T) *receiver {
	r := &receiver{status: 204}
	r.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		x := received{header: req.Header, body: body}
		_ = json.Unmarshal(body, &x.data)
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.status < 300 {
			r.got = append(r.got, x)
		}
		w.WriteHeader(r.status)
	}))
	t.Cleanup(r.Close)
	return r
}

func start(t *testing.T) *env {
	t.Helper()
	db := storetest.Open(t)
	log, err := audit.New(db, storetest.Keyring(t, db, secretbox.AuditChain), storetest.Keyring(t, db, secretbox.AuditCheckpoints))
	if err != nil {
		t.Fatal(err)
	}
	registry, err := connector.NewRegistry(entra.New(), demo.Connector{}, checkOnly{demo.Connector{}})
	if err != nil {
		t.Fatal(err)
	}
	keys := storetest.Keyring(t, db, secretbox.AlertChannels)
	service, err := New(db, log, keys)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, db: db, admin: storetest.Admin(t, db), service: service, clock: time.Now().UTC().Truncate(time.Second), hook: newReceiver(t), registry: registry}
	address := strings.TrimPrefix(e.hook.URL, "https://")
	if e.worker, err = NewWorker(db, log, keys, registry, config.Alerts{InsideHosts: []string{address}}, "https://kp.example"); err != nil {
		t.Fatal(err)
	}
	e.worker.now = func() time.Time { return e.clock }
	guarded := e.worker.sender.client
	e.worker.sender.client = func(host string) *http.Client {
		if host == address {
			return e.hook.Client() // trusts the test certificate
		}
		return guarded(host)
	}
	connections, err := connection.NewWorker(db, log, storetest.Keyring(t, db, secretbox.ConnectionKeys), registry)
	if err != nil {
		t.Fatal(err)
	}
	e.runner = scan.NewRunner(db, log, registry, connections)
	user := e.text(`INSERT INTO users (tenant_id, username, display_name, role, password_hash) VALUES ($1, 'admin', 'Ada', 'admin', '') RETURNING id::text`, db.DefaultTenant)
	e.person = &auth.Principal{Tenant: db.DefaultTenant, User: auth.User{ID: user, DisplayName: "Ada", Role: "admin"}}
	e.conn = e.text(`INSERT INTO connections (tenant_id, connector, name, config) VALUES ($1, 'demo', 'Demo', '{}') RETURNING id::text`, db.DefaultTenant)
	e.app = e.text(`INSERT INTO applications (tenant_id, connection_id, kind, external_id, display_name, source_call) VALUES ($1, $2, 'app_registration', 'a', 'Payroll', 't') RETURNING id::text`, db.DefaultTenant, e.conn)
	return e
}

func (e *env) text(sql string, args ...any) string {
	e.t.Helper()
	var v any
	if err := e.admin.QueryRow(ctx, sql, args...).Scan(&v); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
	return fmt.Sprint(v)
}

func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.admin.Exec(ctx, sql, args...); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
}

// credential adds one that expires after the given time from now.
func (e *env) credential(id string, left time.Duration) string {
	e.t.Helper()
	return e.text(`INSERT INTO credentials (tenant_id, application_id, kind, external_id, display_name, expires_at, source_call, first_seen_at)
		VALUES ($1, $2, 'client_secret', $3, $3, $4, 't', $5) RETURNING id::text`, e.db.DefaultTenant, e.app, id, e.clock.Add(left), e.clock)
}

// scanned records a scan that ended in the given way at the current time.
func (e *env) scanned(status scan.Status) {
	e.t.Helper()
	var problem *string
	if status == scan.Failed {
		p := "It broke."
		problem = &p
	}
	e.exec(`INSERT INTO scans (tenant_id, connection_id, status, requested_at, started_at, finished_at, problem) VALUES ($1, $2, $3, $4, $4, $4, $5)`,
		e.db.DefaultTenant, e.conn, status, e.clock, problem)
}

func (e *env) channel(name, receives string) Channel {
	e.t.Helper()
	c, _, err := e.service.CreateChannel(ctx, e.person, "webhook", name, e.hook.URL+"/in?key=s3cr3t-path", receives)
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

// evaluate brings alerts up to date without scheduling scans.
func (e *env) evaluate() {
	e.t.Helper()
	if err := e.worker.evaluate(ctx, e.db.DefaultTenant); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) deliver() {
	e.t.Helper()
	for {
		if sent, err := e.worker.SendNext(ctx); err != nil {
			e.t.Fatal(err)
		} else if !sent {
			return
		}
	}
}

// after moves the clock and returns what arrived, as one line per message.
func (e *env) after(d time.Duration) (texts []string) {
	e.t.Helper()
	e.clock = e.clock.Add(d)
	e.evaluate()
	e.deliver()
	for _, m := range e.hook.take() {
		var names []string
		for _, a := range m.data.Data.Alerts {
			names = append(names, a.CredentialName+a.Kind[:4])
		}
		slices.Sort(names)
		texts = append(texts, strings.TrimPrefix(m.data.Data.Text, "[Demonstration] ")+" "+strings.Join(names, ","))
	}
	return texts
}

func (e *env) want(got []string, want ...string) {
	e.t.Helper()
	if !slices.Equal(got, want) {
		e.t.Errorf("got  %q\nwant %q", got, want)
	}
}

func (e *env) alerts(resolved bool) []Alert {
	e.t.Helper()
	list, _, err := e.service.List(ctx, e.db.DefaultTenant, resolved, 100, 0)
	if err != nil {
		e.t.Fatal(err)
	}
	return list
}

func (e *env) acknowledge() {
	e.t.Helper()
	for _, a := range e.alerts(false) {
		if err := e.service.Acknowledge(ctx, e.person, a.ID); err != nil {
			e.t.Fatal(err)
		}
	}
}

// Each threshold is reported once, however often the worker looks.
func TestEachThresholdOnce(t *testing.T) {
	e := start(t)
	e.channel("ops", "all")
	e.credential("s", 100*day)
	e.want(e.after(0))
	e.want(e.after(10*day - time.Second)) // 90 days and one second left
	e.want(e.after(time.Second), "1 credential expires soon scred")
	for range 3 {
		e.want(e.after(time.Hour))
	}
	e.want(e.after(29 * day)) // 61 days left
	e.want(e.after(day), "1 credential expires soon scred")
	// The worker was off while two thresholds passed: one message, not two.
	e.want(e.after(47*day), "1 credential expires soon scred") // 12 days left
	if got := e.text(`SELECT string_agg(stage::text, ',' ORDER BY stage DESC) FROM alert_message_items`); got != "90,60,14" {
		t.Errorf("reported thresholds: %s", got)
	}
	if got := e.text(`SELECT count(*) FROM alerts`); got != "1" {
		t.Errorf("%s alerts for one credential", got)
	}
}

// Many workers looking at once still cause one message.
func TestConcurrentLooks(t *testing.T) {
	e := start(t)
	e.channel("ops", "all")
	for i := range 20 {
		e.credential(fmt.Sprint(i), 5*day)
	}
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			if err := e.worker.evaluate(ctx, e.db.DefaultTenant); err != nil {
				t.Error(err)
			}
			for range 3 {
				if _, err := e.worker.SendNext(ctx); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if got := e.hook.take(); len(got) != 1 || len(got[0].data.Data.Alerts) != 20 {
		t.Errorf("%d messages", len(got))
	}
}

func TestMoreAlertsThanFitInOneMessage(t *testing.T) {
	e := start(t)
	e.channel("ops", "all")
	for i := range maxItems + 5 {
		e.credential(fmt.Sprint(i), 50*day)
	}
	var sizes []int
	for range 3 {
		e.evaluate()
		e.deliver()
		for _, m := range e.hook.take() {
			sizes = append(sizes, len(m.data.Data.Alerts))
		}
	}
	if !slices.Equal(sizes, []int{maxItems, 5}) {
		t.Errorf("messages with %v alerts", sizes)
	}
}

func TestEscalation(t *testing.T) {
	e := start(t)
	e.channel("ops", "all")
	e.channel("boss", "escalations")
	e.credential("s", 10*day)
	e.want(e.after(0), "1 credential expires soon scred") // ops only
	e.want(e.after(2 * day))                              // 8 days left: not critical, so no escalation
	e.want(e.after(day), "1 credential expires soon scred")
	e.want(e.after(23 * time.Hour))
	still := "Still open: 1 credential expires soon scred"
	e.want(e.after(time.Hour), still, still) // ops and boss
	e.want(e.after(day), still, still)

	// Someone takes it on: quiet until the next threshold.
	e.acknowledge()
	e.want(e.after(day))
	e.want(e.after(day))
	e.want(e.after(day))
	e.want(e.after(day), "1 credential expires soon scred") // a day left; ops only
	if a := e.alerts(false)[0]; a.AcknowledgedAt != nil || !a.Critical {
		t.Errorf("a new threshold must make the alert urgent again: %+v", a)
	}
	// It expires although someone had taken it on. That escalates at once.
	e.acknowledge()
	gone := "Still open: 1 credential expired scred"
	e.want(e.after(day), gone, gone)
	e.want(e.after(day), gone, gone)
	e.acknowledge()
	e.want(e.after(5 * day))
}

// What had expired before Keyphoenix saw it is reported once, not every day.
func TestOldLeftovers(t *testing.T) {
	e := start(t)
	e.channel("ops", "all")
	e.channel("boss", "escalations")
	e.credential("old", -300*day)
	e.want(e.after(0), "1 credential expired oldcred")
	e.want(e.after(3 * day))
	if e.alerts(false)[0].Critical {
		t.Error("an old leftover is critical")
	}
}

func TestEveryKindHasAName(t *testing.T) {
	for _, k := range connector.Kinds {
		if kindText[string(k)] == "" {
			t.Errorf("messages have no name for %s", k)
		}
	}
}

// Only the credential's absence from a complete scan, or a new date, ends an alert.
func TestResolution(t *testing.T) {
	e := start(t)
	e.channel("ops", "all")
	id := e.credential("s", 20*day)
	other := e.credential("n", 400*day)
	e.want(e.after(0), "1 credential expires soon scred")
	if a := e.alerts(false)[0]; !a.NewerExists {
		t.Error("the newer credential is not mentioned")
	}
	e.exec(`UPDATE applications SET kind = 'vault'`)
	if a := e.alerts(false)[0]; a.NewerExists {
		t.Error("an unrelated secret in the same vault passes for a newer one")
	}
	e.exec(`UPDATE applications SET kind = 'app_registration'`)
	e.scanned(scan.Partial)
	e.evaluate()
	if len(e.alerts(false)) != 1 {
		t.Error("an incomplete scan ended an alert")
	}
	e.exec(`UPDATE credentials SET missing_since = now() WHERE id = $1`, id)
	e.want(e.after(time.Minute))
	if a := e.alerts(true); len(a) != 1 || *a[0].Resolution != "credential_removed" {
		t.Errorf("removed: %+v", a)
	}
	// It comes back: that is news.
	e.exec(`UPDATE credentials SET missing_since = NULL WHERE id = $1`, id)
	e.want(e.after(time.Minute), "1 credential expires soon scred")
	// Its date moves.
	e.exec(`UPDATE credentials SET expires_at = $2 WHERE id = $1`, id, e.clock.Add(300*day))
	e.want(e.after(time.Minute))
	if a := e.alerts(true); *a[0].Resolution != "expiry_changed" {
		t.Errorf("moved: %s", *a[0].Resolution)
	}
	// The connection goes. The history stays readable.
	e.exec(`UPDATE credentials SET expires_at = $2 WHERE id = $1`, other, e.clock.Add(3*day))
	e.want(e.after(time.Minute), "1 credential expires soon ncred")
	e.exec(`DELETE FROM connections`)
	e.want(e.after(time.Minute))
	if a := e.alerts(true)[0]; *a.Resolution != "connection_removed" || *a.Subject != "Payroll" || *a.ConnectionName != "Demo" || len(e.alerts(false)) != 0 {
		t.Errorf("connection removed: %+v", a)
	}
}

// A SAML certificate matters while it signs. Once another one signs, the
// provider itself proves that the switch happened.
func TestSAMLCertificates(t *testing.T) {
	e := start(t)
	e.channel("ops", "all")
	current, waiting := e.credential("current", 5*day), e.credential("waiting", 20*day)
	e.exec(`UPDATE credentials SET kind = 'saml_signing_certificate', signing = (id = $1)`, current)
	e.want(e.after(0), "1 credential expires soon currentcred")
	e.exec(`UPDATE credentials SET signing = (id = $1)`, waiting)
	e.want(e.after(time.Minute), "1 credential expires soon waitingcred")
	if a := e.alerts(true); len(a) != 1 || *a[0].Resolution != "not_signing" {
		t.Errorf("%+v", a)
	}
}

// A channel that is new, or was off, hears what is open now, once.
func TestChannelsCatchUp(t *testing.T) {
	e := start(t)
	e.credential("a", 20*day)
	e.credential("b", 40*day)
	e.want(e.after(0)) // nobody to tell
	c := e.channel("ops", "all")
	both := "2 credentials expire soon acred,bcred"
	e.want(e.after(time.Minute), both)
	turn := func(on bool) {
		if _, err := e.service.UpdateChannel(ctx, e.person, c.ID, "ops", "all", on); err != nil {
			t.Fatal(err)
		}
	}
	turn(false)
	e.want(e.after(12 * day)) // a passes 14 days unheard, b passes 30
	turn(true)
	e.want(e.after(time.Minute), both)
	if err := e.service.DeleteChannel(ctx, e.person, c.ID); err != nil {
		t.Fatal(err)
	}
	if got := e.text(`SELECT count(*) FROM alert_messages WHERE channel_name = 'ops'`); got != "2" {
		t.Errorf("%s messages in the history of a removed channel", got)
	}
}

// A receiver that is down gets one message with everything once it is back,
// and the other channel is told that something is wrong.
func TestBrokenChannel(t *testing.T) {
	e := start(t)
	e.channel("ops", "all")
	e.credential("a", 20*day)
	e.hook.answer(500)
	for _, wait := range []time.Duration{0, time.Minute, 5 * time.Minute} {
		e.want(e.after(wait - time.Second))
		e.want(e.after(time.Second))
	}
	m, err := e.service.Messages(ctx, e.db.DefaultTenant, 10, 0)
	if err != nil || len(m) != 1 || m[0].Failures != 3 || m[0].Status != "waiting" || *m[0].Problem != "The receiver answered with status 500." {
		t.Fatalf("%+v %v", m, err)
	}
	// Not sent again before it is due.
	e.want(e.after(time.Minute))
	if got := e.text(`SELECT failures FROM alert_messages`); got != "3" {
		t.Errorf("%s attempts", got)
	}
	e.credential("b", 5*day)
	e.hook.answer(204)
	e.exec(`UPDATE alert_messages SET next_attempt_at = $1`, e.clock.Add(time.Hour))
	e.channel("second", "all")
	e.want(e.after(time.Second), "2 credentials expire soon, 1 problem with monitoring acred,bcred,deli")
	if a := e.alerts(false)[0]; a.Kind != DeliveryProblem || *a.Subject != "ops" {
		t.Errorf("first alert: %+v", a)
	}
	e.want(e.after(time.Hour), "1 credential expires soon acred") // the message that waited
	e.want(e.after(time.Minute), "1 credential expires soon bcred")
	for _, a := range e.alerts(false) {
		if a.Kind == DeliveryProblem {
			t.Error("the problem is over but the alert is open")
		}
	}
	// What is settled while a message waits is not sent any more.
	e.hook.answer(500)
	e.exec(`UPDATE credentials SET expires_at = $1 WHERE external_id = 'a'`, e.clock.Add(6*day))
	e.after(time.Minute)
	e.exec(`UPDATE credentials SET missing_since = now()`)
	e.hook.answer(204)
	e.want(e.after(time.Hour))
}

func TestScanProblems(t *testing.T) {
	e := start(t)
	e.channel("ops", "all")
	e.scanned(scan.Completed)
	e.clock = e.clock.Add(time.Hour)
	e.scanned(scan.Failed)
	e.want(e.after(time.Minute)) // one failure can be bad luck
	e.scanned(scan.Failed)
	e.want(e.after(time.Minute), "1 problem with monitoring scan")
	e.scanned(scan.Failed)
	e.want(e.after(time.Minute))
	// A new attempt does not end the alert, and so does not repeat it.
	e.exec(`INSERT INTO scans (tenant_id, connection_id, requested_at) VALUES ($1, $2, $3)`, e.db.DefaultTenant, e.conn, e.clock)
	e.want(e.after(time.Minute))
	e.exec(`DELETE FROM scans WHERE status = 'queued'`)
	e.want(e.after(time.Minute))
	// Nothing read for two intervals: critical.
	e.want(e.after(2*day), "Still open: 1 problem with monitoring scan")
	if a := e.alerts(false)[0]; !a.Critical || !strings.Contains(a.Detail, "Nothing was read since") || !strings.Contains(a.Detail, "It broke.") {
		t.Errorf("%+v", a)
	}
	e.scanned(scan.Completed)
	e.want(e.after(time.Minute))
	if len(e.alerts(false)) != 0 {
		t.Error("a complete scan did not end the alert")
	}
}

func TestSchedule(t *testing.T) {
	e := start(t)
	look := func(d time.Duration) string {
		t.Helper()
		e.clock = e.clock.Add(d)
		if err := e.worker.schedule(ctx, e.db.DefaultTenant); err != nil {
			t.Fatal(err)
		}
		return e.text(`SELECT count(*) FROM scans WHERE status = 'queued'`)
	}
	// ends finishes the queued scan as if it had been asked for just now.
	ends := func(status scan.Status) {
		e.exec(`DELETE FROM scans WHERE status = 'queued'`)
		e.scanned(status)
	}
	want := func(got, want, when string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %s scans waiting, want %s", when, got, want)
		}
	}
	want(look(0), "1", "new connection")
	want(look(time.Minute), "1", "already waiting")
	ends(scan.Completed)
	want(look(23*time.Hour), "0", "within the interval")
	want(look(time.Hour), "1", "after the interval")
	ends(scan.Failed)
	want(look(14*time.Minute), "0", "just failed")
	want(look(time.Minute), "1", "first failure")
	ends(scan.Failed)
	want(look(3*time.Hour), "0", "second failure")
	want(look(time.Hour), "1", "second failure, later")
	ends(scan.Partial)
	want(look(5*time.Hour), "0", "partial again")
	off := Defaults
	off.ScanHours = 0
	if err := e.service.SaveSettings(ctx, e.person, off); err != nil {
		t.Fatal(err)
	}
	want(look(100*day), "0", "turned off")
	if got := e.text(`SELECT count(*) FROM audit_events WHERE action = 'scan.requested' AND actor_type <> 'system'`); got != "0" {
		t.Error("scheduled scans must be recorded as Keyphoenix's own")
	}
	if err := e.service.SaveSettings(ctx, e.person, Defaults); err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE connections SET connector = 'check-only'`)
	want(look(day), "0", "a connector that cannot scan yet")
}

// From the demonstration connector's made-up data to a message.
func TestDemonstration(t *testing.T) {
	e := start(t)
	e.exec(`DELETE FROM applications`)
	e.channel("ops", "all")
	if err := e.worker.Look(ctx); err != nil {
		t.Fatal(err)
	}
	if ran, err := e.runner.RunNext(ctx); err != nil || !ran {
		t.Fatal(ran, err)
	}
	if err := e.worker.Look(ctx); err != nil {
		t.Fatal(err)
	}
	e.deliver()
	got := e.hook.take()
	if len(got) != 1 {
		t.Fatalf("%d messages", len(got))
	}
	d := got[0].data
	if d.Type != "alerts.raised" || !d.Data.Demonstration || len(d.Data.Alerts) != 4 || d.Data.URL != "https://kp.example/alerts" ||
		d.Data.Text != "[Demonstration] 1 credential expired, 3 credentials expire soon" {
		t.Errorf("%s", got[0].body)
	}
	for _, secretive := range []string{"demo-cred", "demo-app", "Demo Owner", "3F1C9A5E"} {
		if strings.Contains(string(got[0].body), secretive) {
			t.Errorf("the message contains %s", secretive)
		}
	}
	if o, err := e.service.Overview(ctx, e.db.DefaultTenant); err != nil || o.CheckedAt == nil || o.MailReady {
		t.Errorf("%+v %v", o, err)
	}
}

func TestOwnCertificate(t *testing.T) {
	e := start(t)
	e.channel("ops", "all")
	e.exec(`INSERT INTO connection_certificates (tenant_id, connection_id, state, certificate, thumbprint, not_before, not_after, private_key)
		VALUES ($1, $2, 'active', '', '', now(), $3, '')`, e.db.DefaultTenant, e.conn, e.clock.Add(10*day))
	e.evaluate()
	e.deliver()
	got := e.hook.take()
	if len(got) != 1 || !strings.HasPrefix(got[0].data.Data.Alerts[0].Text, `Keyphoenix's own certificate for the connection "Demo" expires in 10 days`) {
		t.Fatalf("%+v", got)
	}
}

func TestWebhookSignature(t *testing.T) {
	e := start(t)
	c, secret, err := e.service.CreateChannel(ctx, e.person, "webhook", "ops", e.hook.URL+"/in?key=s3cr3t-path", "all")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.service.TestChannel(ctx, e.person, c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.service.TestChannel(ctx, e.person, c.ID); err != ErrTestWaiting {
		t.Errorf("second test: %v", err)
	}
	e.clock = time.Now().Add(time.Second)
	e.deliver()
	got := e.hook.take()
	if len(got) != 1 || got[0].data.Type != "alerts.test" {
		t.Fatalf("%+v", got)
	}
	// As a receiver would check it, from the specification's description.
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil {
		t.Fatal(err)
	}
	verify := func(id, at string, body []byte) bool {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(id + "." + at + "." + string(body)))
		return "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)) == got[0].header.Get("webhook-signature")
	}
	id, at := got[0].header.Get("webhook-id"), got[0].header.Get("webhook-timestamp")
	if !verify(id, at, got[0].body) {
		t.Error("the signature does not match")
	}
	if verify(id, at, append(got[0].body, ' ')) || verify(id, at+"0", got[0].body) {
		t.Error("an altered or replayed message passes")
	}

	// Neither the address nor the secret is readable in the database.
	url := storetest.URLOf(e.db)
	dump, err := exec.Command("pg_dump", url).Output()
	if err != nil {
		t.Skip("pg_dump: ", err)
	}
	for _, private := range []string{"s3cr3t-path", secret, strings.TrimPrefix(secret, "whsec_")} {
		if strings.Contains(string(dump), private) {
			t.Errorf("the database contains %q", private)
		}
	}
}

func TestWebhooksStayOutside(t *testing.T) {
	e := start(t)
	redirect := httptest.NewTLSServer(http.RedirectHandler("https://169.254.169.254/", http.StatusFound))
	defer redirect.Close()
	for address, want := range map[string]string{
		"https://localhost/s3cr3t":        "private network",
		"https://127.0.0.1/s3cr3t":        "private network",
		"https://[::1]/s3cr3t":            "", // the reason depends on whether this machine has IPv6
		"https://169.254.169.254/s3cr3t":  "private network",
		"https://2130706433/s3cr3t":       "", // an encoded 127.0.0.1; only that it fails matters
		"https://example.com:8443/s3cr3t": "only port 443",
		"https://127.0.0.1:5432/s3cr3t":   "only port 443",
		"https://nothing.invalid/s3cr3t":  "",
	} {
		c, _, err := e.service.CreateChannel(ctx, e.person, "webhook", address[8:], address, "all")
		if err != nil {
			t.Fatal(address, err)
		}
		m, err := e.service.TestChannel(ctx, e.person, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		e.clock = time.Now().Add(time.Second)
		e.deliver()
		got := e.text(`SELECT status || ': ' || COALESCE(problem, '') FROM alert_messages WHERE id = $1`, m.ID)
		if !strings.HasPrefix(got, "failed: ") || !strings.Contains(got, want) || strings.Contains(got, "s3cr3t") {
			t.Errorf("%s: %s", address, got)
		}
	}
	// A redirect is refused by the real client.
	host := strings.TrimPrefix(redirect.URL, "https://")
	s := newSender(config.Alerts{InsideHosts: []string{host}}, "")
	s.client = func(h string) *http.Client {
		c := newSender(config.Alerts{}, "").client(h)
		c.Transport = redirect.Client().Transport
		return c
	}
	if err := s.webhook(ctx, &outgoing{id: "x", kind: "test"}, redirect.URL, []byte("k"), time.Now()); err == nil || !strings.Contains(err.Error(), "redirects") {
		t.Errorf("redirect: %v", err)
	}
	for _, address := range []string{"http://example.com/", "https://user:pw@example.com/", "ftp://example.com", "https://", "example.com", "https://example.com/#x"} {
		if _, _, err := e.service.CreateChannel(ctx, e.person, "webhook", "x", address, "all"); err == nil {
			t.Errorf("accepted %s", address)
		}
	}
}

func TestSettingsAreChecked(t *testing.T) {
	e := start(t)
	for name, s := range map[string]Settings{
		"no thresholds":          {nil, 0, 24, 24},
		"zero days":              {[]int{0, 30}, 0, 24, 24},
		"critical at none":       {[]int{30, 7}, 14, 24, 24},
		"never escalates":        {[]int{30, 7}, 7, 0, 24},
		"negative scan interval": {[]int{30, 7}, 7, 24, -1},
	} {
		if err := e.service.SaveSettings(ctx, e.person, s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := e.service.SaveSettings(ctx, e.person, Settings{[]int{7, 45, 7}, 0, 24, 12}); err != nil {
		t.Fatal(err)
	}
	if o, _ := e.service.Overview(ctx, e.db.DefaultTenant); !slices.Equal(o.Thresholds, []int{45, 7}) {
		t.Errorf("%v", o.Thresholds)
	}
	// A new threshold applies to what is already known. Dropping one closes what it raised.
	e.channel("ops", "all")
	e.credential("s", 40*day)
	e.want(e.after(0), "1 credential expires soon scred")
	if err := e.service.SaveSettings(ctx, e.person, Settings{[]int{7}, 0, 24, 12}); err != nil {
		t.Fatal(err)
	}
	e.want(e.after(time.Minute))
	if a := e.alerts(true); len(a) != 1 || *a[0].Resolution != "out_of_range" {
		t.Errorf("%+v", a)
	}
	for _, address := range []string{"a@example.com, b@example.com", "Bob <b@example.com>", "a@example.com\r\nBcc: x@example.com", "nobody"} {
		if _, _, err := e.service.CreateChannel(ctx, e.person, "email", "m", address, "all"); err == nil {
			t.Errorf("accepted %q", address)
		}
	}
}

// mailServer accepts one message for each connection.
func mailServer(t *testing.T, encrypt bool) (address string, messages chan string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	cert := httptest.NewTLSServer(nil)
	config := &tls.Config{Certificates: cert.TLS.Certificates}
	cert.Close()
	messages = make(chan string, 10)
	serve := func(conn net.Conn) {
		defer conn.Close()
		r := bufio.NewReader(conn)
		say := func(s string) { fmt.Fprint(conn, s+"\r\n") }
		say("220 test")
		secure := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
			case strings.HasPrefix(cmd, "EHLO") && encrypt && !secure:
				say("250-test\r\n250 STARTTLS")
			case strings.HasPrefix(cmd, "EHLO"):
				say("250-test\r\n250 AUTH LOGIN PLAIN")
			case cmd == "STARTTLS":
				say("220 go")
				conn = tls.Server(conn, config)
				r, secure = bufio.NewReader(conn), true
			case strings.HasPrefix(cmd, "AUTH"):
				if strings.TrimSpace(line) != "AUTH PLAIN "+base64.StdEncoding.EncodeToString([]byte("\x00kp\x00mail-password")) {
					say("535 no")
					continue
				}
				say("235 ok")
			case strings.HasPrefix(cmd, "RCPT TO:<REFUSED@"):
				say("550 5.1.1 text from the server")
			case cmd == "DATA":
				say("354 go")
				var b strings.Builder
				for {
					line, err := r.ReadString('\n')
					if err != nil || line == ".\r\n" {
						break
					}
					b.WriteString(strings.TrimPrefix(line, "."))
				}
				messages <- b.String()
				say("250 ok")
			case cmd == "QUIT":
				say("221 bye")
				return
			default:
				say("250 ok")
			}
		}
	}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go serve(conn)
		}
	}()
	return l.Addr().String(), messages
}

func TestEmail(t *testing.T) {
	e := start(t)
	address, messages := mailServer(t, true)
	server := &config.Mail{Address: address, From: "keyphoenix@example.com", Username: "kp", Password: "mail-password"}
	e.worker.sender.delivery.Mail = server
	e.worker.sender.roots = e.hook.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	if _, _, err := e.service.CreateChannel(ctx, e.person, "email", "team", "team@example.com", "all"); err != nil {
		t.Fatal(err)
	}
	// Names that try to add a header, end the message, hide text or lure people.
	e.exec(`UPDATE applications SET display_name = $1`, "Pay\u202Eroll\r\nBcc: evil@example.com\r\n.\r\n https://evil.example")
	e.credential("nightly", 5*day)
	e.after(0)
	var raw string
	select {
	case raw = <-messages:
	default:
		t.Fatal("nothing arrived: ", e.text(`SELECT problem FROM alert_messages`))
	}
	m, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(quotedprintable.NewReader(m.Body))
	subject, _ := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	if subject != "[Demonstration] 1 credential expires soon" || m.Header.Get("Bcc") != "" || m.Header.Get("To") != "<team@example.com>" {
		t.Errorf("headers: %v", m.Header)
	}
	for _, want := range []string{`"Pay[U+202E]roll[U+000D][U+000A]Bcc: evil@example.com[U+000D][U+000A].[U+000D][U+000A] https[:]//evil.example": client secret "nightly" expires in 5 days, on `,
		"The data is made up.", "Open Keyphoenix: https://kp.example/alerts", "\r\nCritical\r\n"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("%q is missing from:\n%s", want, body)
		}
	}

	try := func(to string) string {
		t.Helper()
		err := e.worker.sender.email(ctx, &outgoing{id: "x", kind: "test"}, to, time.Now())
		if err == nil {
			t.Fatal("sent")
		}
		return err.Error()
	}
	if got := try("refused@example.com"); got != "Keyphoenix could not send to this recipient: the mail server answered with code 550." {
		t.Error(got)
	}
	server.Password = "wrong-password"
	if got := try("team@example.com"); got != "Keyphoenix could not sign in to the mail server: the mail server answered with code 535." {
		t.Error(got)
	}
	e.worker.sender.roots = nil
	if got := try("team@example.com"); !strings.Contains(got, "certificate is not valid") {
		t.Error(got)
	}
	server.Address, _ = mailServer(t, false)
	if got := try("team@example.com"); !strings.Contains(got, "offers no encryption") {
		t.Error(got)
	}
	e.worker.sender.delivery.Mail = nil
	if got := try("team@example.com"); !strings.Contains(got, "No mail server is set up") {
		t.Error(got)
	}
}
