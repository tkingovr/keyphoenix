package entra

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/connector/connectortest"
	"github.com/tkingovr/keyphoenix/internal/connector/entra/entrasim"
	"github.com/tkingovr/keyphoenix/internal/selfcert"
)

const (
	tenant = "11111111-1111-4111-8111-111111111111"
	client = "22222222-2222-4222-8222-222222222222"
)

func setup(t *testing.T, permissions ...string) (*entrasim.Sim, *Connector, connector.Target) {
	t.Helper()
	id, err := selfcert.New("test", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	sim := &entrasim.Sim{TenantID: tenant, ClientID: client, Certificate: id.Certificate, Permissions: permissions}
	return sim, NewWithClient(sim.Client()), connector.Target{Config: map[string]string{"tenant_id": tenant, "client_id": client}, Identity: id}
}

func outcomes(checks []connector.Check) map[string]connector.CheckOutcome {
	m := map[string]connector.CheckOutcome{}
	for _, c := range checks {
		m[c.ID] = c.Outcome
	}
	return m
}

func TestContract(t *testing.T) {
	_, c, target := setup(t, "Application.Read.All")
	connectortest.Run(t, c, target)
}

func TestCheckOutcomes(t *testing.T) {
	core := []string{"sign_in", "applications", "service_principals", "application_owners", "service_principal_owners", "assigned_to", "own_access"}
	cases := []struct {
		name        string
		permissions []string
		premium     bool
		preview     bool
		status      string
		want        map[string]connector.CheckOutcome
	}{
		{"core permission only", []string{"Application.Read.All"}, true, false, "limited", map[string]connector.CheckOutcome{
			"own_access":  connector.Attention,
			"owner_names": connector.MissingPermission, "delegated_permissions": connector.MissingPermission,
			"sign_ins": connector.MissingPermission, "credential_policy": connector.MissingPermission, "credential_use": connector.Skipped}},
		{"free tenant", append([]string{}, usefulPermissions...), false, false, "limited", map[string]connector.CheckOutcome{
			"sign_ins": connector.LicenseRequired, "owner_names": connector.Passed}},
		{"everything", append([]string{}, usefulPermissions...), true, true, "connected", map[string]connector.CheckOutcome{
			"sign_ins": connector.Passed, "credential_use": connector.Passed, "credential_policy": connector.Passed}},
		{"no consent", nil, true, false, "failed", map[string]connector.CheckOutcome{"applications": connector.MissingPermission}},
		{"can write", append([]string{"Application.ReadWrite.All"}, usefulPermissions...), true, false, "failed", map[string]connector.CheckOutcome{
			"own_access": connector.Failed}},
		{"reads too much", append([]string{"Group.Read.All"}, usefulPermissions...), true, false, "limited", map[string]connector.CheckOutcome{
			"own_access": connector.Attention}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sim, c, target := setup(t, tc.permissions...)
			sim.Premium = tc.premium
			if tc.preview {
				target.Config["test_preview"] = "true"
			}
			checks := c.Check(context.Background(), target)
			got := outcomes(checks)
			if s := connector.Status(checks); s != tc.status {
				t.Errorf("status %s, want %s: %v", s, tc.status, got)
			}
			for id, want := range tc.want {
				if got[id] != want {
					t.Errorf("%s = %s, want %s", id, got[id], want)
				}
			}
			for _, id := range core {
				if tc.status != "failed" && tc.want[id] == "" && got[id] != connector.Passed {
					t.Errorf("%s = %s", id, got[id])
				}
			}
			for _, call := range sim.Calls() {
				if !strings.HasPrefix(call, "GET ") && !strings.HasSuffix(call, "/oauth2/v2.0/token") {
					t.Errorf("a check changed something: %s", call)
				}
			}
			assertClean(t, checks)
		})
	}
}

// assertClean looks for provider values that must not leave the connector.
func assertClean(t *testing.T, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{entrasim.SecretHint, entrasim.PrivateNote, entrasim.AccessToken} {
		if strings.Contains(string(b), canary) {
			t.Errorf("result contains %q", canary)
		}
	}
}

func TestReadOnlyNames(t *testing.T) {
	for name, want := range map[string]bool{
		"Application.Read.All": true, "User.ReadBasic.All": true, "AuditLogsQuery-Entra.Read.All": true, "Policy.Read.ConditionalAccess": true,
		"Application.ReadWrite.All": false, "Application.ReadWrite.OwnedBy": false, "Mail.Send": false,
		"Sites.FullControl.All": false, "RoleManagement.ReadWrite.Directory": false, "User.ReadUpdate.All": false,
	} {
		if got := readOnly.MatchString(name); got != want {
			t.Errorf("readOnly(%s) = %v", name, got)
		}
	}
}

// A write permission is not the only way to change applications: an Entra role
// such as Application Administrator allows it with read permissions alone.
func TestEntraRoleIsRefused(t *testing.T) {
	sim, c, target := setup(t, usefulPermissions...)
	sim.Premium = true
	if got := outcomes(c.Check(context.Background(), target))["own_access"]; got != connector.Passed {
		t.Fatalf("without a role: %s", got)
	}
	sim.Roles = 1
	checks := c.Check(context.Background(), target)
	i := slices.IndexFunc(checks, func(c connector.Check) bool { return c.ID == "own_access" })
	if checks[i].Outcome != connector.Failed || !strings.Contains(checks[i].Detail, "1 Entra role assignment") || connector.Status(checks) != "failed" {
		t.Errorf("with a role: %s %s", checks[i].Outcome, checks[i].Detail)
	}
	// Without the permission to look, the result must not read as a pass.
	sim.Permissions = []string{"Application.Read.All"}
	checks = c.Check(context.Background(), target)
	if checks[i].Outcome != connector.Attention || !strings.Contains(checks[i].Detail, rolesPermission) {
		t.Errorf("role unknown: %s %s", checks[i].Outcome, checks[i].Detail)
	}
}

// A write permission on a later page must still be found.
func TestOwnAccessReadsEveryPage(t *testing.T) {
	sim, c, target := setup(t, append(append([]string{}, usefulPermissions...), "Application.ReadWrite.All")...)
	sim.PageSize = 2
	if got := outcomes(c.Check(context.Background(), target))["own_access"]; got != connector.Failed {
		t.Errorf("own_access = %s", got)
	}
	sim.PageSize, sim.Roles = 1, 3
	sim.Permissions = append([]string{}, usefulPermissions...)
	checks := c.Check(context.Background(), target)
	i := slices.IndexFunc(checks, func(c connector.Check) bool { return c.ID == "own_access" })
	if !strings.Contains(checks[i].Detail, "3 Entra role assignment") {
		t.Errorf("detail: %s", checks[i].Detail)
	}
}

func TestExcessAccessIsNamed(t *testing.T) {
	_, c, target := setup(t, "Application.Read.All", "Application.ReadWrite.All")
	checks := c.Check(context.Background(), target)
	i := slices.IndexFunc(checks, func(c connector.Check) bool { return c.ID == "own_access" })
	if !strings.Contains(checks[i].Detail, "Application.ReadWrite.All") {
		t.Errorf("detail: %s", checks[i].Detail)
	}
}

func TestSignInFailuresAreExplained(t *testing.T) {
	cases := []struct {
		name, want string
		change     func(*entrasim.Sim, connector.Target)
	}{
		{"unknown certificate", "AADSTS700027", func(s *entrasim.Sim, _ connector.Target) {
			other, _ := selfcert.New("other", time.Now())
			s.Certificate = other.Certificate
		}},
		{"unknown tenant", "AADSTS90002", func(s *entrasim.Sim, _ connector.Target) { s.TenantID = client }},
		{"unknown application", "AADSTS700016", func(s *entrasim.Sim, _ connector.Target) { s.ClientID = tenant }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sim, c, target := setup(t, "Application.Read.All")
			tc.change(sim, target)
			checks := c.Check(context.Background(), target)
			if checks[0].Outcome != connector.Failed || !strings.Contains(checks[0].Detail, tc.want) {
				t.Errorf("sign-in: %s %s", checks[0].Outcome, checks[0].Detail)
			}
			if got := outcomes(checks)["applications"]; got != connector.Skipped {
				t.Errorf("applications = %s after a failed sign-in", got)
			}
			assertClean(t, checks)
		})
	}
}

func TestThrottling(t *testing.T) {
	sim, c, target := setup(t, "Application.Read.All")
	g, err := signIn(context.Background(), c.http, target)
	if err != nil {
		t.Fatal(err)
	}
	var waited []time.Duration
	g.wait = func(_ context.Context, d time.Duration) error { waited = append(waited, d); return nil }

	sim.Throttle(2)
	if err := g.get(context.Background(), v1+"/applications", &anyItem{}); err != nil || len(waited) != 2 || waited[0] != time.Second {
		t.Errorf("after 2 refusals: %v, waited %v", err, waited)
	}
	sim.Throttle(100)
	waited = nil
	if err := g.get(context.Background(), v1+"/applications", &anyItem{}); err == nil || len(waited) != 3 {
		t.Errorf("gave up after %d waits: %v", len(waited), err)
	}
}

// A next-page link comes from a response. Following a forged one would hand the
// access token to whoever forged it.
func TestTokenStaysWithGraph(t *testing.T) {
	sim, c, target := setup(t, "Application.Read.All")
	g, err := signIn(context.Background(), c.http, target)
	if err != nil {
		t.Fatal(err)
	}
	before := len(sim.Calls())
	for _, link := range []string{"https://evil.example/v1.0/applications", "http://graph.microsoft.com/v1.0/applications",
		"https://graph.microsoft.com.evil.example/", "https://graph.microsoft.com@evil.example/", "https://graph.microsoft.com:444/", "//evil.example/"} {
		if err := g.get(context.Background(), link, &anyItem{}); err == nil {
			t.Errorf("followed %s", link)
		}
	}
	if len(sim.Calls()) != before {
		t.Error("a request was sent")
	}
}
