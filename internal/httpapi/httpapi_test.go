package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"crypto/x509"
	"encoding/pem"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tkingovr/keyphoenix/internal/alert"
	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/auth"
	"github.com/tkingovr/keyphoenix/internal/connection"
	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/connector/demo"
	"github.com/tkingovr/keyphoenix/internal/connector/entra"
	"github.com/tkingovr/keyphoenix/internal/connector/entra/entrasim"
	"github.com/tkingovr/keyphoenix/internal/connector/keyvault"
	"github.com/tkingovr/keyphoenix/internal/connector/keyvault/keyvaultsim"
	"github.com/tkingovr/keyphoenix/internal/connector/okta"
	"github.com/tkingovr/keyphoenix/internal/connector/okta/oktasim"
	"github.com/tkingovr/keyphoenix/internal/inventory"
	"github.com/tkingovr/keyphoenix/internal/scan"
	"github.com/tkingovr/keyphoenix/internal/secretbox"
	"github.com/tkingovr/keyphoenix/internal/store/storetest"
)

const (
	setupToken = "test-setup-token-0123456789"
	password   = "correct horse battery"
	tenantID   = "11111111-1111-4111-8111-111111111111"
	clientID   = "22222222-2222-4222-8222-222222222222"
)

type env struct {
	t      *testing.T
	url    string
	sim    *entrasim.Sim
	okta   *oktasim.Sim
	vaults *keyvaultsim.Sim
	admin  *pgxpool.Pool // the database, without restrictions
	log    *audit.Log
	server *Server
	runner *scan.Runner
}

// person is a browser or a script.
type person struct {
	env   *env
	http  *http.Client
	token string
}

func start(t *testing.T) *env {
	t.Helper()
	db := storetest.Open(t)
	log, err := audit.New(db, storetest.Keyring(t, db, secretbox.AuditChain), storetest.Keyring(t, db, secretbox.AuditCheckpoints))
	if err != nil {
		t.Fatal(err)
	}
	sim := &entrasim.Sim{TenantID: tenantID, ClientID: clientID, Permissions: []string{"Application.Read.All"}}
	oktaSim := &oktasim.Sim{Scopes: []string{"okta.apps.read", "okta.roles.read"}, Role: "CUSTOM"}
	vaultSim := keyvaultsim.New(time.Now())
	registry, err := connector.NewRegistry(entra.NewWithClient(sim.Client()), okta.NewWithClient(oktaSim.Client()), keyvault.NewWithClient(vaultSim.Client()), demo.Connector{})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := connection.NewWorker(db, log, storetest.Keyring(t, db, secretbox.ConnectionKeys), registry)
	if err != nil {
		t.Fatal(err)
	}
	worker.Poll = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); worker.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	connections := connection.New(db, log, registry)
	runner := scan.NewRunner(db, log, registry, worker)
	alerts, err := alert.New(db, log, storetest.Keyring(t, db, secretbox.AlertChannels))
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Alerts: alerts, Scans: scan.New(db, log, registry), DB: db, Auth: auth.New(db, log, setupToken), Connections: connections, Registry: registry, Log: log,
		Checkpoints: func() ([]audit.Checkpoint, error) { return nil, nil }, PublicOrigin: "https://kp.example",
		Pages: fstest.MapFS{"index.html": {Data: []byte("<title>Keyphoenix</title>")}}}
	s.Inventory = inventory.New(db, log, registry)
	h, err := s.Handler()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &env{t: t, url: srv.URL, sim: sim, okta: oktaSim, vaults: vaultSim, admin: storetest.Admin(t, db), log: log, server: s, runner: runner}
}

func (e *env) visitor() *person {
	jar, _ := cookiejar.New(nil)
	return &person{env: e, http: &http.Client{Jar: jar}}
}

// call sends a request and returns the status and decoded body.
func (p *person) call(method, path string, in any) (int, map[string]any) {
	p.env.t.Helper()
	var body bytes.Buffer
	if in != nil {
		if err := json.NewEncoder(&body).Encode(in); err != nil {
			p.env.t.Fatal(err)
		}
	}
	req, err := http.NewRequest(method, p.env.url+apiPrefix+path, &body)
	if err != nil {
		p.env.t.Fatal(err)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if p.token != "" {
		req.Header.Set("Authorization", "Bearer "+p.token)
	}
	resp, err := p.http.Do(req)
	if err != nil {
		p.env.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// must is call, for requests that have to succeed.
func (p *person) must(method, path string, in any) map[string]any {
	p.env.t.Helper()
	status, out := p.call(method, path, in)
	if status >= 300 {
		p.env.t.Fatalf("%s %s: %d %v", method, path, status, out)
	}
	return out
}

type m = map[string]any

func (e *env) setup() *person {
	e.t.Helper()
	p := e.visitor()
	p.must("POST", "/setup", m{"setup_token": setupToken, "username": "admin", "display_name": "Admin", "password": password})
	return e.signIn("admin")
}

func (e *env) signIn(username string) *person {
	e.t.Helper()
	p := e.visitor()
	p.must("POST", "/session", m{"username": username, "password": password})
	return p
}

func (e *env) user(admin *person, role string) *person {
	e.t.Helper()
	admin.must("POST", "/users", m{"username": role + "1", "display_name": role, "role": role, "password": password})
	return e.signIn(role + "1")
}

// script returns a caller with a new API token of p. Without permissions, the
// token can only view.
func (p *person) script(permissions ...string) *person {
	p.env.t.Helper()
	out := p.must("POST", "/account/tokens", m{"name": "script", "days": 30, "permissions": permissions})
	return &person{env: p.env, http: http.DefaultClient, token: out["value"].(string)}
}

func TestSetup(t *testing.T) {
	e := start(t)
	p := e.visitor()
	in := m{"setup_token": "wrong", "username": "admin", "display_name": "A", "password": password}
	if status, _ := p.call("POST", "/setup", in); status != 403 {
		t.Errorf("wrong setup token: %d", status)
	}
	in["setup_token"] = setupToken
	in["password"] = "short"
	if status, _ := p.call("POST", "/setup", in); status != 422 {
		t.Errorf("short password: %d", status)
	}
	in["password"] = password
	p.must("POST", "/setup", in)
	in["username"] = "second"
	if status, _ := p.call("POST", "/setup", in); status != 409 {
		t.Errorf("second setup: %d", status)
	}
}

func fill(path string) string {
	return regexp.MustCompile(`\{\w+\}`).ReplaceAllString(path, "00000000-0000-4000-8000-000000000000")
}

// Every route is tried by every kind of caller, so a new route cannot be left
// open by accident.
func TestAccessRules(t *testing.T) {
	e := start(t)
	e.server.visitors = newLimiter(1e6, 1e6) // this test sends more than a visitor may
	admin := e.setup()
	callers := map[string]*person{"nobody": e.visitor(), "admin": admin, "admin view token": admin.script(),
		"admin token": admin.script("connections.test", "scans.run", "audit.read", "changes.request")}
	for _, role := range []string{"viewer", "operator", "approver"} {
		callers[role] = e.user(admin, role)
	}
	allowed := func(who string, a access) bool {
		if a.public {
			return true
		}
		role, token := strings.CutSuffix(who, " token")
		if token && (a.person || a.perm == auth.ManageUsers || a.perm == auth.ManageConnections || a.perm == auth.ApproveChanges ||
			a.perm == auth.AcknowledgeAlerts || a.perm == auth.ManageAlerts) {
			return false
		}
		if role, view := strings.CutSuffix(role, " view"); view {
			return slices.Contains(auth.Roles[role], a.perm) && a.perm == auth.View
		}
		return slices.Contains(auth.Roles[role], a.perm)
	}
	for _, rt := range routes {
		if rt.path == "/session" { // signing out would end the test's sessions
			continue
		}
		for who, p := range callers {
			status, _ := p.call(rt.method, fill(rt.path), nil)
			refused := status == 401 || status == 403
			if who == "nobody" && !rt.access.public && status != 401 {
				t.Errorf("%s %s without sign-in: %d", rt.method, rt.path, status)
			}
			if allowed(who, rt.access) == refused {
				t.Errorf("%s %s as %s: %d", rt.method, rt.path, who, status)
			}
		}
	}
	// Refusals are recorded.
	events := fmt.Sprint(admin.must("GET", "/audit/events?limit=500", nil))
	if !strings.Contains(events, "access.denied") {
		t.Error("refused requests are missing from the audit log")
	}
}

// A token does what it was given at creation and nothing else: not more than
// its owner, and nothing that needs a person.
func TestTokenScopes(t *testing.T) {
	e := start(t)
	admin := e.setup()
	operator := e.user(admin, "operator")
	for name, c := range map[string]struct {
		who         *person
		permissions []string
		status      int
	}{
		"needs a person":      {admin, []string{"changes.approve"}, 422},
		"needs a person too":  {admin, []string{"users.manage"}, 422},
		"more than the owner": {operator, []string{"audit.read"}, 422},
		"unknown":             {admin, []string{"everything"}, 422},
		"within the role":     {operator, []string{"connections.test", "connections.test"}, 200},
	} {
		if status, _ := c.who.call("POST", "/account/tokens", m{"name": "t", "days": 1, "permissions": c.permissions}); status != c.status {
			t.Errorf("%s: %d", name, status)
		}
	}
	view := admin.script()
	if got := fmt.Sprint(view.must("GET", "/session", nil)["permissions"]); got != "[view]" {
		t.Errorf("a token without permissions has %s", got)
	}
	if status, body := view.call("GET", "/audit/events", nil); status != 403 || body["error"].(m)["code"] != "token_scope" {
		t.Errorf("view-only token read the audit log: %d %v", status, body)
	}
	audit := admin.script("audit.read")
	audit.must("GET", "/audit/events", nil)
	if status, body := audit.call("GET", "/users", nil); status != 403 || body["error"].(m)["code"] != "person_required" {
		t.Errorf("token listed people: %d %v", status, body)
	}
	listed := fmt.Sprint(admin.must("GET", "/account/tokens", nil))
	if !strings.Contains(listed, "[view audit.read]") {
		t.Errorf("the list does not show what a token may do: %s", listed)
	}
	if got := fmt.Sprint(admin.must("GET", "/audit/key", nil)["algorithm"]); got != "Ed25519" {
		t.Errorf("audit key: %s", got)
	}
}

// Strangers cause failed sign-ins, so they must not be able to fill the audit
// log or hold its lock at will.
func TestFailedSignInsDoNotFloodTheAuditLog(t *testing.T) {
	e := start(t)
	admin := e.setup()
	e.server.signIns = newLimiter(1e6, 1e6)
	for range auth.MaxFailureEntries + 20 {
		if status, _ := e.visitor().call("POST", "/session", m{"username": "nobody", "password": "wrong wrong wrong"}); status != 401 {
			t.Fatalf("status %d", status)
		}
	}
	events := admin.must("GET", "/audit/events?limit=500", nil)["events"].([]any)
	failed := 0
	for _, ev := range events {
		if ev.(m)["action"] == "sign_in.failed" {
			failed++
		}
	}
	if failed != auth.MaxFailureEntries {
		t.Errorf("%d failed sign-ins have their own entry, want %d", failed, auth.MaxFailureEntries)
	}
}

func TestSessionsEnd(t *testing.T) {
	e := start(t)
	admin := e.setup()
	viewer := e.user(admin, "viewer")
	script := viewer.script()
	id := viewer.must("GET", "/session", nil)["user"].(m)["id"].(string)
	gone := func(why string, people ...*person) {
		t.Helper()
		for i, p := range people {
			if status, _ := p.call("GET", "/session", nil); status != 401 {
				t.Errorf("%s: caller %d still has access (%d)", why, i, status)
			}
		}
	}
	other := e.signIn("viewer1")
	other.must("DELETE", "/session", nil)
	gone("signed out", other)

	other = e.signIn("viewer1")
	other.must("PUT", "/account/password", m{"current_password": password, "new_password": password + "!"})
	gone("password changed", viewer, script)
	script = other.script()
	admin.must("PATCH", "/users/"+id, m{"role": "admin"})
	gone("role changed", other, script)

	admin.must("PATCH", "/users/"+id, m{"disabled": true})
	gone("disabled", other)
	if status, _ := e.visitor().call("POST", "/session", m{"username": "viewer1", "password": password + "!"}); status != 401 {
		t.Errorf("disabled person signed in: %d", status)
	}
	me := admin.must("GET", "/session", nil)["user"].(m)["id"].(string)
	if status, _ := admin.call("PATCH", "/users/"+me, m{"role": "viewer"}); status != 422 {
		t.Errorf("the last administrator was removed: %d", status)
	}
}

func TestCrossSiteAndMalformedRequests(t *testing.T) {
	e := start(t)
	admin := e.setup()
	send := func(contentType, body string, header ...string) int {
		req, _ := http.NewRequest("POST", e.url+apiPrefix+"/connections", strings.NewReader(body))
		req.Header.Set("Content-Type", contentType)
		for i := 0; i < len(header); i += 2 {
			req.Header.Set(header[i], header[i+1])
		}
		resp, err := admin.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	good := `{"connector":"demo","name":"x"}`
	for _, tc := range []struct {
		name string
		got  int
		want int
	}{
		{"cross-site fetch", send("application/json", good, "Sec-Fetch-Site", "cross-site"), 403},
		{"foreign origin", send("application/json", good, "Origin", "https://evil.example"), 403},
		{"form post", send("application/x-www-form-urlencoded", "connector=demo"), 415},
		{"unknown field", send("application/json", `{"connector":"demo","name":"x","admin":true}`), 400},
		{"two values", send("application/json", good+good), 400},
		{"too large", send("application/json", `{"name":"`+strings.Repeat("x", maxBody)+`"}`), 413},
		{"own origin", send("application/json", good, "Origin", "https://kp.example"), 200},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, tc.got, tc.want)
		}
	}
}

func TestSignInIsLimited(t *testing.T) {
	e := start(t)
	e.setup()
	p := e.visitor()
	last := 0
	for range 12 {
		last, _ = p.call("POST", "/session", m{"username": "admin", "password": "a wrong password"})
	}
	if last != 429 {
		t.Errorf("after 12 wrong passwords: %d", last)
	}
}

func TestClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	for _, tc := range []struct{ remote, forwarded, want string }{
		{"203.0.113.9:1", "1.2.3.4", "203.0.113.9"}, // not from a trusted proxy
		{"10.0.0.1:1", "1.2.3.4", "1.2.3.4"},
		{"10.0.0.1:1", "6.6.6.6, 1.2.3.4", "1.2.3.4"}, // the first part was sent by the visitor
		{"10.0.0.1:1", "1.2.3.4, 10.0.0.2", "1.2.3.4"},
		{"10.0.0.1:1", "", "10.0.0.1"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tc.remote
		r.Header.Set("X-Forwarded-For", tc.forwarded)
		if got := clientIP(r, trusted); got != tc.want {
			t.Errorf("clientIP(%s, %q) = %s, want %s", tc.remote, tc.forwarded, got, tc.want)
		}
	}
}

// upload gives the simulator a certificate, as an administrator would in Entra.
func (e *env) upload(p *person, connectionID string, cert m) {
	e.t.Helper()
	resp, err := p.http.Get(e.url + apiPrefix + "/connections/" + connectionID + "/certificates/" + cert["id"].(string))
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var body bytes.Buffer
	_, _ = body.ReadFrom(resp.Body)
	block, rest := pem.Decode(body.Bytes())
	if block == nil || block.Type != "CERTIFICATE" || len(rest) > 0 {
		e.t.Fatalf("download is not one public certificate: %s", body.String())
	}
	if e.sim.Certificate, err = x509.ParseCertificate(block.Bytes); err != nil {
		e.t.Fatal(err)
	}
}

func byState(c m, state string) m {
	for _, x := range c["certificates"].([]any) {
		if x := x.(m); x["state"] == state {
			return x
		}
	}
	return nil
}

func TestEntraConnectionFromStartToFinish(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(old)

	e := start(t)
	admin := e.setup()
	c := admin.must("POST", "/connections", m{"connector": "entra", "name": "Contoso", "config": m{"tenant_id": tenantID, "client_id": clientID}})
	path := "/connections/" + c["id"].(string)

	if run := admin.must("POST", path+"/checks", nil); run["status"] != "failed" || !strings.Contains(fmt.Sprint(run), "Upload the certificate") {
		t.Errorf("before the certificate is uploaded: %v", run)
	}
	first := byState(c, "active")
	e.upload(admin, c["id"].(string), first)
	if run := admin.must("POST", path+"/checks", nil); run["status"] != "limited" {
		t.Errorf("with the core permission: %v", run["status"])
	}

	// Replace Keyphoenix's own certificate.
	c = admin.must("POST", path+"/certificates", nil)
	if status, _ := admin.call("POST", path+"/certificates", nil); status != 422 {
		t.Errorf("two waiting certificates: %d", status)
	}
	if status, out := admin.call("POST", path+"/certificates/activate", nil); status != 422 {
		t.Errorf("activated a certificate that Entra does not know: %d %v", status, out)
	}
	if got := byState(admin.must("GET", path, nil), "active"); got["id"] != first["id"] {
		t.Error("a failed activation replaced the working certificate")
	}
	second := byState(c, "pending")
	e.upload(admin, c["id"].(string), second)
	if c = admin.must("POST", path+"/certificates/activate", nil); byState(c, "active")["id"] != second["id"] || byState(c, "pending") != nil {
		t.Errorf("after activation: %v", c["certificates"])
	}
	var kept bool
	if err := e.admin.QueryRow(context.Background(), `SELECT private_key IS NOT NULL FROM connection_certificates WHERE id = $1`, first["id"]).Scan(&kept); err != nil || kept {
		t.Errorf("the replaced private key was not erased (%v)", err)
	}

	script := admin.script("connections.test", "audit.read")
	script.must("POST", path+"/checks", nil)
	if status, _ := e.visitor().call("POST", "/session", m{"username": "CANARY-typed-in-wrong-box", "password": "CANARY-password"}); status != 401 {
		t.Error("wrong sign-in accepted")
	}
	if status, _ := admin.call("PUT", path, m{"name": "Contoso", "config": m{"tenant_id": clientID, "client_id": clientID}}); status != 422 {
		t.Errorf("connection moved to another tenant: %d", status)
	}
	admin.must("PUT", path, m{"name": "Contoso Ltd", "config": m{"tenant_id": tenantID, "client_id": clientID}})
	if status, _ := admin.call("PUT", path, m{"name": "Contoso", "config": m{"tenant_id": "CANARY-secret", "client_id": clientID}}); status != 422 {
		t.Error("invalid setting accepted")
	}

	// Scan the tenant. The second scan has less access and finds a new secret.
	scanNow := func(want string, credentials float64) {
		t.Helper()
		admin.must("POST", path+"/scans", nil)
		if ran, err := e.runner.RunNext(context.Background()); err != nil || !ran {
			t.Fatal(ran, err)
		}
		last := admin.must("GET", path+"/scans?limit=1", nil)["scans"].([]any)[0].(m)
		if last["status"] != want || last["counts"].(m)["credentials"] != credentials {
			t.Errorf("scan: %v", last)
		}
	}
	e.sim.Permissions = []string{"Application.Read.All", "Directory.Read.All", "User.Read.All"}
	scanNow("completed", 4)
	e.sim.Permissions = []string{"Application.Read.All"}
	e.sim.Directory = entrasim.Example()
	app := e.sim.Directory.Applications[0]
	app["passwordCredentials"] = append(app["passwordCredentials"].([]entrasim.Object), entrasim.Object{
		"keyId": "b0000000-0000-4000-8000-000000000099", "hint": entrasim.SecretHint, "displayName": "second", "endDateTime": "2028-01-01T00:00:00Z"})
	scanNow("completed", 5)
	e.sim.Permissions = []string{"Application.Read.All", "Application.ReadWrite.All"}
	scanNow("failed", 0) // an identity that can write is refused before anything is read
	e.sim.Permissions = []string{"Application.Read.All"}

	// Nothing private may be in the database, the log output or an API answer.
	stored := e.dump()
	answers := fmt.Sprint(admin.must("GET", "/audit/events?limit=500", nil), admin.must("GET", path, nil))
	cookies, _ := url.Parse(e.url)
	private := []string{"CANARY", `"` + entrasim.SecretHint, "\t" + entrasim.SecretHint, password, setupToken, "PRIVATE KEY", script.token, admin.http.Jar.Cookies(cookies)[0].Value}
	for name, text := range map[string]string{"database": stored, "log output": logs.String(), "API answers": answers} {
		for _, p := range private {
			if strings.Contains(text, p) {
				t.Errorf("%s contains private value %.12q", name, p)
			}
		}
	}
	if !strings.Contains(stored, "connection.tested") || !strings.Contains(logs.String(), "/checks") {
		t.Error("the search did not cover the database and log output")
	}
	for _, found := range []string{entrasim.PayrollApp, "b0000000-0000-4000-8000-000000000099", "DA20FCA696C4F83E8A9AED59BE33368ED421F3C1", "credential.found"} {
		if !strings.Contains(stored, found) {
			t.Errorf("the scan did not save %s", found)
		}
	}
	if strings.Contains(stored, `"hint"`) {
		t.Error("the database contains a secret hint")
	}

	admin.must("DELETE", path, nil)
	if rep := admin.must("GET", "/audit/verification", nil); rep["intact"] != true {
		t.Errorf("audit log: %v", rep)
	}
}

// dump returns the whole database as text.
func (e *env) dump() string {
	e.t.Helper()
	config := e.admin.Config().ConnConfig
	u := url.URL{Scheme: "postgres", User: url.UserPassword(config.User, config.Password), Host: fmt.Sprintf("%s:%d", config.Host, config.Port), Path: "/" + config.Database}
	out, err := exec.Command("pg_dump", "--data-only", "--enable-row-security=false", u.String()).Output()
	if err != nil {
		if out, err = exec.Command("pg_dump", "--data-only", u.String()).Output(); err != nil {
			e.t.Fatal("pg_dump: ", err)
		}
	}
	// Binary columns are written in hexadecimal, so search their bytes as well.
	var text strings.Builder
	text.Write(out)
	for _, h := range regexp.MustCompile(`\\\\x([0-9a-f]{2,})`).FindAllStringSubmatch(string(out), -1) {
		var raw []byte
		_, _ = fmt.Sscanf(h[1], "%x", &raw)
		text.Write(raw)
		text.WriteString(base64.StdEncoding.EncodeToString(raw))
	}
	return text.String()
}

func TestDemonstrationNeverMixesWithRealData(t *testing.T) {
	e := start(t)
	admin := e.setup()
	real := m{"connector": "entra", "name": "Real", "config": m{"tenant_id": tenantID, "client_id": clientID}}
	made := m{"connector": "demo", "name": "Demo"}
	c := admin.must("POST", "/connections", made)
	if c["demonstration"] != true {
		t.Error("the demonstration is not labelled")
	}
	if status, _ := admin.call("POST", "/connections", real); status != 422 {
		t.Errorf("real connection beside a demonstration: %d", status)
	}
	admin.must("DELETE", "/connections/"+c["id"].(string), nil)
	admin.must("POST", "/connections", real)
	if status, _ := admin.call("POST", "/connections", made); status != 422 {
		t.Errorf("demonstration beside a real connection: %d", status)
	}
}

func TestScanThroughTheAPI(t *testing.T) {
	e := start(t)
	admin := e.setup()
	path := "/connections/" + admin.must("POST", "/connections", m{"connector": "demo", "name": "Demo"})["id"].(string)
	operator := e.user(admin, "operator").script("scans.run")
	if queued := operator.must("POST", path+"/scans", nil); queued["status"] != "queued" {
		t.Errorf("a new scan is %v", queued["status"])
	}
	if status, _ := admin.call("POST", path+"/scans", nil); status != 409 {
		t.Errorf("a second scan beside a waiting one: %d", status)
	}
	if ran, err := e.runner.RunNext(context.Background()); err != nil || !ran {
		t.Fatal(ran, err)
	}
	last := admin.must("GET", path+"/scans?limit=1", nil)["scans"].([]any)[0].(m)
	if last["status"] != "completed" || last["counts"].(m)["credentials"] != 6.0 {
		t.Errorf("scan: %v", last)
	}
	if status, _ := admin.call("GET", fill("/connections/{id}/scans"), nil); status != 404 {
		t.Errorf("scans of an unknown connection: %d", status)
	}
}

func TestInventoryThroughTheAPI(t *testing.T) {
	e := start(t)
	admin := e.setup()
	path := "/connections/" + admin.must("POST", "/connections", m{"connector": "demo", "name": "Demo"})["id"].(string)
	admin.must("POST", path+"/scans", nil)
	if ran, err := e.runner.RunNext(context.Background()); err != nil || !ran {
		t.Fatal(ran, err)
	}
	viewer := e.user(admin, "viewer")
	page := viewer.must("GET", "/credentials?limit=2&offset=1&sort=application", nil)
	list := page["credentials"].([]any)
	if len(list) != 2 || page["total"] != 6.0 {
		t.Fatalf("page: %v", page)
	}
	id := list[0].(m)["id"].(string)
	if got := viewer.must("GET", "/credentials/"+id, nil); got["id"] != id || got["siblings"] == nil {
		t.Errorf("one record: %v", got)
	}
	if status, _ := viewer.call("GET", fill("/credentials/{id}"), nil); status != 404 {
		t.Errorf("an unknown credential: %d", status)
	}
	for _, query := range []string{"?limit=0", "?limit=201", "?offset=-1", "?knd=certificate", "?kind=password", "?sort=id;drop", "?q=%00", "?kind=certificate&kind=certificate",
		"/export", "/export?format=xlsx", "/export?format=csv&limit=1"} {
		if status, _ := viewer.call("GET", "/credentials"+query, nil); status != 422 {
			t.Errorf("GET /credentials%s: %d", query, status)
		}
	}

	resp, err := viewer.http.Get(e.url + apiPrefix + "/credentials/export?format=csv&kind=client_secret")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || strings.Count(string(body), "\r\n") != 4 || !strings.Contains(resp.Header.Get("Content-Disposition"), ".csv") ||
		resp.Header.Get("Content-Type") != "text/csv; charset=utf-8" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("export: %d %v\n%s", resp.StatusCode, resp.Header, body)
	}
	if events := fmt.Sprint(admin.must("GET", "/audit/events?limit=5", nil)); !strings.Contains(events, "inventory.exported") {
		t.Error("the export is missing from the audit log")
	}
	limited := false
	for range 7 {
		status, _ := viewer.call("GET", "/credentials/export?format=json", nil)
		limited = limited || status == 429
	}
	if !limited {
		t.Error("exports are not limited")
	}
}

func TestOpenAPIMatchesRoutes(t *testing.T) {
	documented := map[string]bool{}
	path := ""
	paths, _, _ := strings.Cut(string(openAPI), "\ncomponents:")
	for _, line := range strings.Split(paths, "\n") {
		if p := regexp.MustCompile(`^  (/\S*):$`).FindStringSubmatch(line); p != nil {
			path = p[1]
		} else if o := regexp.MustCompile(`^    (get|post|put|patch|delete):$`).FindStringSubmatch(line); o != nil {
			documented[strings.ToUpper(o[1])+" "+path] = true
		}
	}
	for _, rt := range routes {
		key := rt.method + " " + rt.path
		if !documented[key] {
			t.Errorf("%s is not in openapi.yaml", key)
		}
		delete(documented, key)
	}
	for key := range documented {
		t.Errorf("openapi.yaml describes %s, which does not exist", key)
	}
}

func TestOpenAPIListsEveryKind(t *testing.T) {
	found := 0
	for _, list := range regexp.MustCompile(`enum: \[([^\]]*)\]`).FindAllStringSubmatch(string(openAPI), -1) {
		values := strings.Split(list[1], ", ")
		for first, all := range map[string][]string{"client_secret": kindNames(), "app_registration": connector.ApplicationKinds} {
			if !slices.Contains(values, first) {
				continue
			}
			found++
			for _, k := range all {
				if !slices.Contains(values, k) {
					t.Errorf("openapi.yaml lacks %s in %s", k, list[0])
				}
			}
		}
	}
	if found < 5 {
		t.Errorf("found only %d lists of kinds", found)
	}
}

func kindNames() (names []string) {
	for _, k := range connector.Kinds {
		names = append(names, string(k))
	}
	return names
}

func TestSecurityHeadersAndPages(t *testing.T) {
	e := start(t)
	for _, path := range []string{"/", "/connections/abc", apiPrefix + "/setup"} {
		resp, err := http.Get(e.url + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'none'") {
			t.Errorf("%s: %d, %v", path, resp.StatusCode, resp.Header)
		}
	}
	if status, _ := e.visitor().call("GET", "/nothing", nil); status != 404 {
		t.Errorf("unknown API address: %d", status)
	}
}

func TestAlertRoutes(t *testing.T) {
	e := start(t)
	admin := e.setup()
	viewer := e.user(admin, "viewer")
	in := m{"kind": "webhook", "name": "ops", "address": "https://hooks.example.com/services/s3cr3t", "receives": "all"}
	out := admin.must("POST", "/alerts/channels", in)
	if s, _ := out["signing_secret"].(string); !strings.HasPrefix(s, "whsec_") {
		t.Errorf("signing secret: %q", s)
	}
	if status, _ := admin.call("POST", "/alerts/channels", in); status != 422 {
		t.Errorf("second channel with the same name: %d", status)
	}
	id := out["channel"].(m)["id"].(string)
	if status, _ := admin.call("POST", "/alerts/channels/"+id+"/tests", nil); status != 200 {
		t.Errorf("test message: %d", status)
	}
	if status, _ := admin.call("POST", "/alerts/channels/"+id+"/tests", nil); status != 409 {
		t.Errorf("second test message: %d", status)
	}
	admin.must("PUT", "/alerts/settings", m{"thresholds": []int{45, 5}, "critical_days": 5, "escalate_hours": 12, "scan_hours": 6})
	seen := fmt.Sprint(admin.must("GET", "/alerts/channels", nil), viewer.must("GET", "/alerts/messages", nil), viewer.must("GET", "/alerts/settings", nil),
		viewer.must("GET", "/alerts", nil), admin.must("GET", "/audit/events", nil))
	if strings.Contains(seen, "s3cr3t") || strings.Contains(seen, "whsec_") {
		t.Error("a webhook's private details can be read back")
	}
	if !strings.Contains(seen, "hooks.example.com") || !strings.Contains(seen, "thresholds:[45 5]") || !strings.Contains(seen, "alert.channel_created") {
		t.Errorf("missing from the answers: %s", seen)
	}
	admin.must("DELETE", "/alerts/channels/"+id, nil)
	if status, _ := admin.call("DELETE", "/alerts/channels/"+id, nil); status != 404 {
		t.Errorf("removed twice: %d", status)
	}
}
