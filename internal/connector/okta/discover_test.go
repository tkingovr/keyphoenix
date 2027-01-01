package okta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/connector/okta/oktasim"
)

// scan runs a discovery through the registry, as the runner does.
func scan(t *testing.T, c *Connector, target connector.Target) (map[string]connector.Application, []connector.Gap, error) {
	t.Helper()
	reg, err := connector.NewRegistry(c)
	if err != nil {
		t.Fatal(err)
	}
	apps := map[string]connector.Application{}
	gaps, err := reg.Discover(context.Background(), "okta", target, func(a connector.Application) error {
		if _, twice := apps[a.ExternalID]; twice {
			t.Errorf("%s was emitted twice", a.ExternalID)
		}
		apps[a.ExternalID] = a
		return nil
	})
	assertClean(t, apps)
	assertClean(t, gaps)
	return apps, gaps, err
}

func TestDiscover(t *testing.T) {
	sim, c, target := setup(t)
	apps, gaps, err := scan(t, c, target)
	if err != nil || len(gaps) != 0 || len(apps) != 8 {
		t.Fatalf("%d applications, gaps %v, error %v", len(apps), gaps, err)
	}
	assertReadOnly(t, sim)

	payroll := apps[oktasim.Payroll]
	if len(payroll.Credentials) != 2 {
		t.Fatalf("Payroll: %+v", payroll.Credentials)
	}
	now, next := payroll.Credentials[0], payroll.Credentials[1]
	if now.Kind != connector.SAMLCertificate || now.Signing == nil || !*now.Signing || next.Signing == nil || *next.Signing {
		t.Errorf("which certificate signs: %+v %+v", now, next)
	}
	if days := time.Until(now.ExpiresAt).Hours() / 24; days < 18 || days > 21 || len(now.Thumbprint) != 40 {
		t.Errorf("expires in %.0f days, thumbprint %q", days, now.Thumbprint)
	}
	if len(payroll.Dependencies) != 2 || payroll.Dependencies[1].Name != "Finance" {
		t.Errorf("Payroll's groups: %+v", payroll.Dependencies)
	}

	wiki := apps[oktasim.Wiki]
	if wiki.Attributes["status"] != "inactive" || len(wiki.Credentials) != 1 {
		t.Errorf("a deactivated application: %+v", wiki)
	}
	if d := apps[oktasim.Travel].Dependencies; len(d) != 1 || d[0].TargetID != oktasim.Wiki || d[0].Kind != "application" {
		t.Errorf("a shared certificate: %+v", d)
	}

	portal := apps[oktasim.Portal].Credentials
	if len(portal) != 2 || portal[0].Kind != connector.ClientSecret || portal[0].DisplayName != "Client secret (turned off)" || portal[1].DisplayName != "Client secret" ||
		portal[1].ValidFrom.IsZero() || !portal[1].ExpiresAt.IsZero() {
		t.Errorf("client secrets: %+v", portal)
	}
	if k := apps[oktasim.Reports].Credentials; len(k) != 1 || k[0].Kind != connector.Certificate || k[0].DisplayName != "reports-2025" {
		t.Errorf("public keys: %+v", k)
	}
	sim.Org.JWKS[oktasim.Reports][0]["id"] = nil
	if again, gaps, err := scan(t, c, target); err != nil || len(gaps) != 0 || len(again[oktasim.Reports].Credentials) != 1 {
		t.Errorf("a key without an ID: %v %v", gaps, err)
	}
	if len(apps[oktasim.Phone].Credentials) != 0 || len(apps[oktasim.Bookmark].Credentials) != 0 {
		t.Error("credentials where there are none")
	}
}

// Without the setting, a scan must not even ask for client credentials.
func TestDiscoverWithoutClientCredentials(t *testing.T) {
	sim, c, target := setup(t)
	delete(target.Config, "client_credentials")
	apps, gaps, err := scan(t, c, target)
	if err != nil || len(gaps) != 0 || len(apps) != 8 {
		t.Fatal(len(apps), gaps, err)
	}
	for id, a := range apps {
		for _, cr := range a.Credentials {
			if cr.Kind != connector.SAMLCertificate {
				t.Errorf("%s has a %s", id, cr.Kind)
			}
		}
	}
	for _, call := range sim.Calls() {
		if strings.HasSuffix(call, "/secrets") || strings.HasSuffix(call, "/jwks") {
			t.Errorf("asked: %s", call)
		}
	}
}

func TestDiscoverReadsEveryPage(t *testing.T) {
	_, c, target := setup(t)
	want, _, err := scan(t, c, target)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*oktasim.Sim){
		"small pages":  func(s *oktasim.Sim) { s.PageSize = 1 },
		"wrapped keys": func(s *oktasim.Sim) { s.WrappedJWKS = true },
		"nonces":       func(s *oktasim.Sim) { s.NonceForCalls = true },
		"no proofs":    func(s *oktasim.Sim) { s.NoProofs = true },
		"busy":         func(s *oktasim.Sim) { s.Throttle(5) },
	} {
		sim, c, target := setup(t)
		change(sim)
		got, gaps, err := scan(t, c, target)
		if err != nil || len(gaps) != 0 {
			t.Errorf("%s: %v %v", name, gaps, err)
		}
		for id := range want {
			if len(got[id].Credentials) != len(want[id].Credentials) || len(got[id].Dependencies) != len(want[id].Dependencies) {
				t.Errorf("%s: %s differs", name, id)
			}
		}
	}
}

func TestDiscoverReportsWhatItCouldNotRead(t *testing.T) {
	path := func(id, rest string) string { return "/api/v1/apps/" + id + "/" + rest }
	for _, tc := range []struct {
		name, path string
		status     int
		call       string // of the expected gap; empty for none
	}{
		{"certificates refused", path(oktasim.Payroll, "credentials/keys"), 403, callKeys},
		{"certificates broken", path(oktasim.Payroll, "credentials/keys"), 500, callKeys},
		{"connection lost", path(oktasim.Payroll, "credentials/keys"), -1, callKeys},
		{"secrets refused", path(oktasim.Portal, "credentials/secrets"), 403, callSecrets},
		{"keys refused", path(oktasim.Reports, "credentials/jwks"), 403, callJWKS},
		{"details not found, application still there", path(oktasim.Portal, "credentials/secrets"), 404, callSecrets},
		{"groups broken", path(oktasim.Payroll, "groups"), 500, callGroups},
		{"groups refused for one", path(oktasim.Payroll, "groups"), 403, callGroups},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sim, c, target := setup(t)
			sim.Fail = func(p string) int {
				if p == tc.path {
					return tc.status
				}
				return 0
			}
			apps, gaps, err := scan(t, c, target)
			if err != nil || len(apps) != 8 {
				t.Fatalf("%d applications, %v", len(apps), err)
			}
			if tc.call == "" && len(gaps) != 0 || tc.call != "" && (len(gaps) != 1 || gaps[0].Call != tc.call) {
				t.Errorf("gaps: %+v", gaps)
			}
		})
	}
}

// A next-page link that leads elsewhere must neither be followed nor end the
// list as if it were complete.
func TestDiscoverForgedNextLink(t *testing.T) {
	sim, c, target := setup(t)
	sim.PageSize, sim.NextLink = 2, "https://evil.example/api/v1/apps"
	_, gaps, err := scan(t, c, target)
	if err != nil || len(gaps) == 0 || gaps[0].Call != callApps {
		t.Errorf("%v %v", gaps, err)
	}
	for _, call := range sim.Calls() {
		if strings.Contains(call, "evil") {
			t.Error(call)
		}
	}
}

func TestDiscoverWhileAnApplicationIsDeleted(t *testing.T) {
	sim, c, target := setup(t)
	sim.Fail = func(p string) int {
		if strings.HasPrefix(p, "/api/v1/apps/"+oktasim.Payroll) {
			return 404
		}
		return 0
	}
	apps, gaps, err := scan(t, c, target)
	if _, there := apps[oktasim.Payroll]; err != nil || len(gaps) != 0 || there || len(apps) != 7 {
		t.Errorf("%d applications, %v %v", len(apps), gaps, err)
	}
}

func TestDiscoverGivesUp(t *testing.T) {
	var failure *connector.Failure
	sim, c, target := setup(t)
	sim.Fail = func(string) int { return 500 }
	if apps, _, err := scan(t, c, target); !errors.As(err, &failure) || len(apps) != 0 {
		t.Errorf("nothing readable: %d applications, %v", len(apps), err)
	}

	sim, c, target = setup(t)
	sim.Org = oktasim.Example()
	for i := range 300 {
		id := fmt.Sprintf("0oaMANY%013d", i)
		app := oktasim.Object{"id": id, "label": id, "status": "ACTIVE", "signOnMode": "SAML_2_0"}
		sim.Org.Apps = append(sim.Org.Apps, app)
	}
	sim.Fail = func(p string) int {
		if strings.HasSuffix(p, "/keys") {
			return 400
		}
		return 0
	}
	if _, gaps, err := scan(t, c, target); !errors.As(err, &failure) || len(gaps) != maxFailures {
		t.Errorf("a scan that keeps failing: %d gaps, %v", len(gaps), err)
	}

	sim, c, target = setup(t)
	sim.Scopes = nil
	if _, _, err := scan(t, c, target); !errors.As(err, &failure) || !strings.Contains(failure.Reason, "Grant okta.apps.read") {
		t.Errorf("a refused sign-in: %v", err)
	}
}

func TestDiscoverOddRecords(t *testing.T) {
	sim, c, target := setup(t)
	sim.Org = oktasim.Example()
	o := sim.Org
	// Repeated while the list changed, and one with an ID that would change the address.
	o.Apps = append(o.Apps, o.Apps[1], oktasim.Object{"id": "../users", "label": "odd", "status": "ACTIVE", "signOnMode": "SAML_2_0"})
	o.Apps[2]["created"] = "yesterday"
	o.Apps[2]["credentials"] = oktasim.Object{"signing": oktasim.Object{"kid": "not-in-the-list"}}
	key := o.Keys[oktasim.Travel][0]
	key["x5c"] = []string{"bm90IGEgY2VydGlmaWNhdGU="}
	o.Keys[oktasim.Travel] = append(o.Keys[oktasim.Travel], key)
	o.Groups[oktasim.Payroll] = append(o.Groups[oktasim.Payroll], o.Groups[oktasim.Payroll][0])

	apps, gaps, err := scan(t, c, target)
	if err != nil || len(apps) != 8 || len(gaps) != 2 || gaps[0].Reason != unusableID || gaps[1].Call != callKeys {
		t.Fatalf("%d applications, %v %v", len(apps), gaps, err)
	}
	travel := apps[oktasim.Travel].Credentials
	if len(travel) != 1 || travel[0].Thumbprint != "" || travel[0].ExpiresAt.IsZero() || travel[0].Signing != nil {
		t.Errorf("a certificate that cannot be read: %+v", travel)
	}
}

// Okta can answer a lack of permission with an empty list. If that passed for a
// complete scan, every certificate would be marked as missing.
func TestDiscoverMissingCertificateIsAGap(t *testing.T) {
	for name, change := range map[string]func(*oktasim.Org){
		"none listed":            func(o *oktasim.Org) { o.Keys[oktasim.Payroll] = nil },
		"current one not listed": func(o *oktasim.Org) { o.Keys[oktasim.Payroll] = o.Keys[oktasim.Payroll][1:] },
		"no readable expiry": func(o *oktasim.Org) {
			o.Keys[oktasim.Payroll][1]["x5c"] = []string{"AAAA"}
			o.Keys[oktasim.Payroll][1]["expiresAt"] = "soon"
		},
	} {
		sim, c, target := setup(t)
		sim.Org = oktasim.Example()
		change(sim.Org)
		if apps, gaps, err := scan(t, c, target); err != nil || len(apps) != 8 || len(gaps) != 1 || gaps[0].Call != callKeys {
			t.Errorf("%s: %v %v", name, gaps, err)
		}
	}
}

// Groups refused for one application, after others were shown, are not an
// optional detail that nobody has permission for.
func TestDiscoverGroupsRefusedLater(t *testing.T) {
	sim, c, target := setup(t)
	sim.Fail = func(p string) int {
		if p == "/api/v1/apps/"+oktasim.Portal+"/groups" {
			return 403
		}
		return 0
	}
	if _, gaps, err := scan(t, c, target); err != nil || len(gaps) != 1 || gaps[0].Call != callGroups {
		t.Errorf("%v %v", gaps, err)
	}
	sim.Fail = func(p string) int {
		if strings.HasSuffix(p, "/groups") {
			return 403
		}
		return 0
	}
	if _, gaps, err := scan(t, c, target); err != nil || len(gaps) != 0 {
		t.Errorf("without the permission: %v %v", gaps, err)
	}
}

// One certificate for a whole org must not make a link between every two
// applications.
func TestManyApplicationsShareACertificate(t *testing.T) {
	var all []app
	for i := range maxShared + 2 {
		a := app{ID: okID(fmt.Sprintf("0oaMANY%013d", i)), Label: "x"}
		all = append(all, a)
	}
	if d := shared(all[0], all); len(d) != 1 || !strings.HasPrefix(d[0].Name, "21 other") {
		t.Errorf("%+v", d)
	}
	if d := shared(all[0], all[:maxShared+1]); len(d) != maxShared || slices.ContainsFunc(d, func(d connector.Dependency) bool { return d.TargetID == string(all[0].ID) }) {
		t.Errorf("%d links", len(d))
	}
}

func TestKeySet(t *testing.T) {
	for text, want := range map[string]int{`[]`: 0, `[{"id":"pks1234567"}]`: 1, `{"jwks":{"keys":[{"id":"pks1234567"},{}]}}`: 2, `{"jwks":{"keys":[]}}`: 0, `{}`: -1, `"x"`: -1} {
		var k keySet
		err := json.Unmarshal([]byte(text), &k)
		if want < 0 && err == nil || want >= 0 && (err != nil || len(k) != want) {
			t.Errorf("%s: %v %v", text, k, err)
		}
	}
}
