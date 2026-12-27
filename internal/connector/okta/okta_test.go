package okta

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/connector/connectortest"
	"github.com/tkingovr/keyphoenix/internal/connector/okta/oktasim"
	"github.com/tkingovr/keyphoenix/internal/selfcert"
)

// Making a key takes long, so the tests share one.
var newIdentity = sync.OnceValues(func() (*connector.Identity, error) { return selfcert.New("test", time.Now()) })

func setup(t *testing.T) (*oktasim.Sim, *Connector, connector.Target) {
	t.Helper()
	id, err := newIdentity()
	if err != nil {
		t.Fatal(err)
	}
	key, err := selfcert.PublicJWK(id.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	sim := &oktasim.Sim{Key: &key, Scopes: []string{readApps, readRoles}, Role: "CUSTOM"}
	c := NewWithClient(sim.Client())
	c.wait = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	return sim, c, connector.Target{Identity: id,
		Config: map[string]string{"domain": oktasim.Domain, "client_id": oktasim.ClientID, "client_credentials": "true"}}
}

func find(checks []connector.Check, id string) connector.Check {
	i := slices.IndexFunc(checks, func(c connector.Check) bool { return c.ID == id })
	return checks[i]
}

// assertClean looks for provider values that must not leave the connector.
func assertClean(t *testing.T, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "CANARY") {
		t.Errorf("result contains a private value: %s", b)
	}
}

func assertReadOnly(t *testing.T, sim *oktasim.Sim) {
	t.Helper()
	for _, call := range sim.Calls() {
		if !strings.HasPrefix(call, "GET "+oktasim.Domain+"/") && call != "POST "+oktasim.Domain+"/oauth2/v1/token" {
			t.Errorf("not a read: %s", call)
		}
	}
}

func TestContract(t *testing.T) {
	_, c, target := setup(t)
	connectortest.Run(t, c, target)
}

func TestCheckOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name, status, check string
		want                connector.CheckOutcome
		detail              string
		change              func(*oktasim.Sim, connector.Target)
	}{
		{"everything", "connected", "own_access", connector.Passed, "refused all", func(*oktasim.Sim, connector.Target) {}},
		{"nonce for every call", "connected", "groups", connector.Passed, "", func(s *oktasim.Sim, _ connector.Target) { s.NonceForCalls = true }},
		{"application without proofs", "limited", "sign_in", connector.Attention, "Proof of Possession", func(s *oktasim.Sim, _ connector.Target) { s.NoProofs = true }},
		{"unknown key", "failed", "sign_in", connector.Failed, "Add the public key", func(s *oktasim.Sim, _ connector.Target) { s.Key.KeyID = "other" }},
		{"scope not granted", "failed", "sign_in", connector.Failed, "Grant okta.apps.read", func(s *oktasim.Sim, _ connector.Target) { s.Scopes = nil }},
		// Okta then answers with success and nothing in it.
		{"no role", "failed", "applications", connector.MissingPermission, "Admin roles tab", func(s *oktasim.Sim, _ connector.Target) { s.Role = "" }},
		{"role without client credentials", "failed", "client_secrets", connector.MissingPermission, "", func(s *oktasim.Sim, _ connector.Target) { s.NoClientCredentials = true }},
		{"client credentials off", "connected", "client_secrets", connector.Skipped, "Off by default", func(s *oktasim.Sim, t connector.Target) {
			s.NoClientCredentials = true
			delete(t.Config, "client_credentials")
		}},
		{"can change applications", "failed", "own_access", connector.Failed, "okta.apps.manage", func(s *oktasim.Sim, _ connector.Target) { s.Scopes = append(s.Scopes, "okta.apps.manage") }},
		{"super administrator", "failed", "own_role", connector.Failed, "SUPER_ADMIN", func(s *oktasim.Sim, _ connector.Target) { s.Role = "SUPER_ADMIN" }},
		{"application administrator", "limited", "own_role", connector.Attention, "broader", func(s *oktasim.Sim, _ connector.Target) { s.Role = "APP_ADMIN" }},
		{"certificates hidden", "failed", "saml_certificates", connector.MissingPermission, "listed no certificate", func(s *oktasim.Sim, _ connector.Target) {
			s.Org = oktasim.Example()
			s.Org.Keys = nil
		}},
		{"role unknown", "limited", "own_role", connector.MissingPermission, "okta.roles.read", func(s *oktasim.Sim, _ connector.Target) { s.Scopes = []string{readApps} }},
		{"application of another org", "failed", "client_secrets", connector.Failed, "", func(s *oktasim.Sim, _ connector.Target) {
			s.Org = oktasim.Example()
			s.Org.Apps = s.Org.Apps[1:]
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sim, c, target := setup(t)
			tc.change(sim, target)
			checks := c.Check(context.Background(), target)
			got := find(checks, tc.check)
			if s := connector.Status(checks); s != tc.status || got.Outcome != tc.want || !strings.Contains(got.Detail, tc.detail) {
				t.Errorf("status %s, %s = %s %q", s, tc.check, got.Outcome, got.Detail)
			}
			assertClean(t, checks)
			assertReadOnly(t, sim)
		})
	}
}

// Every permission to make changes must be found, and a request that Okta
// neither grants nor refuses must not read as a pass.
func TestOwnAccess(t *testing.T) {
	for _, scope := range writeScopes {
		sim, c, target := setup(t)
		sim.Scopes = append(sim.Scopes, scope)
		if got := find(c.Check(context.Background(), target), "own_access"); got.Outcome != connector.Failed || !strings.Contains(got.Detail, scope) {
			t.Errorf("%s: %s %s", scope, got.Outcome, got.Detail)
		}
	}
	sim, c, target := setup(t)
	s, err := c.signIn(context.Background(), sim.Client(), target, readApps)
	if err != nil {
		t.Fatal(err)
	}
	sim.Key = nil // from now on Okta refuses, but not because of the scope
	if outcome, _, err := ownAccess(context.Background(), s); err == nil || outcome == connector.Passed {
		t.Errorf("an unclear answer gave %q, %v", outcome, err)
	}
}

func TestSettings(t *testing.T) {
	d := New().Describe()
	good := map[string]string{"domain": " Example.okta.com ", "client_id": oktasim.ClientID}
	got, err := connector.CleanConfig(d, good)
	if err != nil || got["domain"] != "example.okta.com" || got["client_id"] != oktasim.ClientID {
		t.Fatalf("%v %v", got, err)
	}
	for _, h := range []string{"example-admin.okta.com", "okta.com", "a.b.okta.com", "example.okta.com.evil.example", "evil.example/.okta.com",
		"example.okta.com:444", "https://example.okta.com", "user@example.okta.com", "127.0.0.1", "example.okta.com\n", "example.oktaxcom", "-a.okta.com"} {
		if validHost(h) {
			t.Errorf("accepted the domain %q", h)
		}
	}
	for _, h := range []string{"a.okta.com", "acme.oktapreview.com", "acme-2.okta-emea.com"} {
		if !validHost(h) {
			t.Errorf("refused the domain %q", h)
		}
	}
	// A client secret, which someone might paste by mistake, is longer.
	if _, err := connector.CleanConfig(d, map[string]string{"domain": "example.okta.com", "client_id": "0oa" + strings.Repeat("x", 61)}); err == nil || strings.Contains(err.Error(), "xxx") {
		t.Errorf("secret as client ID: %v", err)
	}
}

// The database could hold an address that never went through CleanConfig.
func TestStoredAddressIsCheckedAgain(t *testing.T) {
	sim, c, target := setup(t)
	target.Config["domain"] = "evil.example"
	if checks := c.Check(context.Background(), target); checks[0].Outcome != connector.Failed || len(sim.Calls()) != 0 {
		t.Errorf("%s, requests: %v", checks[0].Outcome, sim.Calls())
	}
}

// A next-page link comes from an answer. Following a forged one would hand the
// token to whoever forged it.
func TestTokenStaysInTheOrg(t *testing.T) {
	sim, c, target := setup(t)
	s, err := c.signIn(context.Background(), sim.Client(), target, readApps)
	if err != nil {
		t.Fatal(err)
	}
	before := len(sim.Calls())
	for _, link := range []string{"https://evil.example/api/v1/apps", "http://example.okta.com/api/v1/apps", "https://example.okta.com.evil.example/",
		"https://example.okta.com@evil.example/", "https://example.okta.com:444/", "//evil.example/", "https://other.okta.com/api/v1/apps", ""} {
		if _, err := s.get(context.Background(), link, &anyItem{}); err == nil {
			t.Errorf("followed %s", link)
		}
	}
	if len(sim.Calls()) != before {
		t.Error("a request was sent")
	}
}

func TestNextLink(t *testing.T) {
	for _, tc := range []struct {
		lines []string
		want  string
	}{
		{[]string{`<https://a.okta.com/x?limit=1>; rel="self"`, `<https://a.okta.com/x?after=2>; rel="next"`}, "https://a.okta.com/x?after=2"},
		{[]string{`<https://a.okta.com/x>; rel="self", <https://a.okta.com/y>; rel="next"`}, "https://a.okta.com/y"},
		{[]string{`<https://a.okta.com/x?a=1,2>; rel="self", <https://a.okta.com/y?a=1,2>; rel="next"`}, "https://a.okta.com/y?a=1,2"},
		{[]string{`<https://a.okta.com/x>; rel="self"`}, ""},
		{nil, ""},
	} {
		if got := nextLink(http.Header{"Link": tc.lines}); got != tc.want {
			t.Errorf("%v: %q", tc.lines, got)
		}
	}
}

func TestThrottling(t *testing.T) {
	sim, c, target := setup(t)
	var waited []time.Duration
	c.wait = func(_ context.Context, d time.Duration) error { waited = append(waited, d); return nil }
	s, err := c.signIn(context.Background(), sim.Client(), target, readApps)
	if err != nil {
		t.Fatal(err)
	}
	address := "https://" + oktasim.Domain + "/api/v1/apps"
	sim.Throttle(2)
	if _, err := s.get(context.Background(), address, &[]anyItem{}); err != nil || len(waited) != 2 || waited[0] < 2*time.Second || waited[0] > 5*time.Second {
		t.Errorf("after 2 refusals: %v, waited %v", err, waited)
	}
	sim.Throttle(100)
	waited = nil
	if _, err := s.get(context.Background(), address, &[]anyItem{}); status(err) != 429 || len(waited) != 3 {
		t.Errorf("gave up after %d waits: %v", len(waited), err)
	}
}

func TestUntilReset(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	h := func(reset, date string) http.Header {
		return http.Header{"X-Rate-Limit-Reset": {reset}, "Date": {date}}
	}
	// Okta's clock is an hour behind this machine's.
	okta := now.Add(-time.Hour)
	if got := untilReset(h("9", okta.Format(http.TimeFormat))); got != time.Second {
		t.Errorf("a time long past: %v", got)
	}
	if got := untilReset(http.Header{"X-Rate-Limit-Reset": {jsonNumber(okta.Unix() + 30)}, "Date": {okta.Format(http.TimeFormat)}}); got != 31*time.Second {
		t.Errorf("with another clock: %v", got)
	}
	for _, bad := range []string{"", "soon", "0", "-5"} {
		if got := untilReset(h(bad, "")); got != 0 {
			t.Errorf("%q: %v", bad, got)
		}
	}
}

func jsonNumber(n int64) string { b, _ := json.Marshal(n); return string(b) }

// A scan can last longer than a token.
func TestTokenIsRenewed(t *testing.T) {
	sim, c, target := setup(t)
	sim.TokenLife = 100
	s, err := c.signIn(context.Background(), sim.Client(), target, readApps)
	if err != nil {
		t.Fatal(err)
	}
	first := s.token
	if _, err := s.get(context.Background(), "https://"+oktasim.Domain+"/api/v1/apps", &[]anyItem{}); err != nil || s.token != first {
		t.Errorf("a new token was replaced: %v", err)
	}
	s.until = time.Now().Add(40 * time.Second) // less than half its life
	if _, err := s.get(context.Background(), "https://"+oktasim.Domain+"/api/v1/apps", &[]anyItem{}); err != nil || s.token == first {
		t.Errorf("the token was not renewed: %v", err)
	}
}
