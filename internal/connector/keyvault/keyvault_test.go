package keyvault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/connector/connectortest"
	"github.com/tkingovr/keyphoenix/internal/connector/keyvault/keyvaultsim"
	"github.com/tkingovr/keyphoenix/internal/selfcert"
)

// Making a key takes long, so the tests share one.
var newIdentity = sync.OnceValues(func() (*connector.Identity, error) { return selfcert.New("test", time.Now()) })

var today = time.Now().UTC().Truncate(24 * time.Hour)

func setup(t *testing.T) (*keyvaultsim.Sim, *Connector, connector.Target) {
	t.Helper()
	id, err := newIdentity()
	if err != nil {
		t.Fatal(err)
	}
	sim := keyvaultsim.New(today)
	sim.Certificate = id.Certificate
	c := NewWithClient(sim.Client())
	c.wait = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	t.Cleanup(func() { assertReadOnly(t, sim) })
	return sim, c, connector.Target{Identity: id, Config: map[string]string{
		"tenant_id": keyvaultsim.TenantID, "client_id": keyvaultsim.ClientID, "subscription_id": keyvaultsim.Subscription}}
}

// allowed are the only requests the connector may make. None of them returns
// the value of a secret.
var allowed = []*regexp.Regexp{
	regexp.MustCompile(`^(GET|POST) login\.microsoftonline\.com/`),
	regexp.MustCompile(`^GET management\.azure\.com/subscriptions/[^/]+/providers/Microsoft\.KeyVault/vaults$`),
	regexp.MustCompile(`^GET management\.azure\.com/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.KeyVault/vaults/[^/]+(/providers/Microsoft\.Authorization/permissions)?$`),
	regexp.MustCompile(`^GET [a-z0-9-]+\.vault\.azure\.net/(secrets|keys|certificates)$`),
}

// assertReadOnly runs after every test.
func assertReadOnly(t *testing.T, sim *keyvaultsim.Sim) {
	for _, call := range sim.Calls() {
		if !slices.ContainsFunc(allowed, func(r *regexp.Regexp) bool { return r.MatchString(call) }) {
			t.Errorf("a request that must not be made: %s", call)
		}
	}
}

// assertClean looks for provider values that must not leave the connector.
func assertClean(t *testing.T, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), keyvaultsim.Canary) {
		t.Errorf("result contains a private value: %s", b)
	}
}

func find(checks []connector.Check, id string) connector.Check {
	return checks[slices.IndexFunc(checks, func(c connector.Check) bool { return c.ID == id })]
}

func discover(c *Connector, target connector.Target) (map[string]connector.Application, []connector.Gap, error) {
	reg, err := connector.NewRegistry(c)
	if err != nil {
		return nil, nil, err
	}
	apps := map[string]connector.Application{}
	gaps, err := reg.Discover(context.Background(), "azure_key_vault", target, func(a connector.Application) error { apps[a.DisplayName] = a; return nil })
	return apps, gaps, err
}

func TestContract(t *testing.T) {
	_, c, target := setup(t)
	connectortest.Run(t, c, target)
}

func TestCheckOutcomes(t *testing.T) {
	type sim = keyvaultsim.Sim
	for _, tc := range []struct {
		name, status, check string
		want                connector.CheckOutcome
		detail              string
		change              func(*sim, connector.Target)
	}{
		{"everything", "connected", "own_access", connector.Passed, "only names and dates", func(*sim, connector.Target) {}},
		{"unknown certificate", "failed", "sign_in", connector.Failed, "Upload the certificate", func(s *sim, _ connector.Target) { s.Certificate = nil }},
		{"wrong client", "failed", "sign_in", connector.Failed, "AADSTS700016", func(_ *sim, t connector.Target) { t.Config["client_id"] = keyvaultsim.TenantID }},
		{"no role", "failed", "vaults", connector.MissingPermission, "Key Vault Reader", func(s *sim, _ connector.Target) { s.Actions = nil }},
		{"wrong subscription", "failed", "vaults", connector.Failed, "Check the subscription ID", func(_ *sim, t connector.Target) { t.Config["subscription_id"] = keyvaultsim.TenantID }},
		{"can read values", "failed", "own_access", connector.Failed, "getSecret", func(s *sim, _ connector.Target) {
			s.DataActions = append(slices.Clone(s.DataActions), "Microsoft.KeyVault/vaults/secrets/getSecret/action")
		}},
		{"can do everything", "failed", "own_access", connector.Failed, "(*)", func(s *sim, _ connector.Target) { s.Actions = []string{"*"} }},
		{"can read other services' data", "failed", "own_access", connector.Failed, "*/read", func(s *sim, _ connector.Target) {
			s.DataActions = append(slices.Clone(s.DataActions), "*/read")
		}},
		{"strange permission", "failed", "own_access", connector.Failed, "cannot recognize", func(s *sim, _ connector.Target) {
			s.Actions = append(slices.Clone(s.Actions), "<b>CANARY</b>")
		}},
		{"policy allows values", "failed", "own_access", connector.Failed, "secrets/get", func(s *sim, _ connector.Target) { s.Vaults[1].Policies = []string{"List", "Get"} }},
		{"no policy for Keyphoenix", "limited", "own_access", connector.Attention, "contoso-legacy", func(s *sim, _ connector.Target) { s.Vaults[1].Policies = nil }},
		{"private vault", "limited", "own_access", connector.Attention, "private network", func(s *sim, _ connector.Target) { s.Vaults[0].Private = true }},
		{"one firewall", "connected", "secrets", connector.Passed, "contoso-legacy", func(s *sim, _ connector.Target) { s.Vaults[0].Refuses = "ForbiddenByFirewall" }},
		{"firewalls everywhere", "failed", "secrets", connector.Failed, "firewall refuses", func(s *sim, _ connector.Target) {
			for _, v := range s.Vaults {
				v.Refuses = "ForbiddenByFirewall"
			}
		}},
		{"no access to secrets", "failed", "secrets", connector.MissingPermission, "ForbiddenByRbac", func(s *sim, _ connector.Target) {
			s.DataActions, s.Vaults = s.DataActions[:1], s.Vaults[:1]
		}},
		{"throttled", "connected", "vaults", connector.Passed, "", func(s *sim, _ connector.Target) { s.Throttle(2) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c, target := setup(t)
			tc.change(s, target)
			checks := c.Check(context.Background(), target)
			got := find(checks, tc.check)
			if status := connector.Status(checks); status != tc.status || got.Outcome != tc.want || !strings.Contains(got.Detail, tc.detail) {
				t.Errorf("%s, %+v", status, got)
			}
			assertClean(t, checks)
		})
	}
}

func TestDiscover(t *testing.T) {
	for _, size := range []int{0, 1, 2} {
		s, c, target := setup(t)
		s.PageSize = size
		apps, gaps, err := discover(c, target)
		if err != nil || len(gaps) != 0 || len(apps) != 3 {
			t.Fatalf("page size %d: %d vaults, %v, %v", size, len(apps), gaps, err)
		}
		assertClean(t, apps)
		pay := apps["contoso-payments"]
		if pay.Kind != "vault" || pay.ExternalID != "contoso-payments.vault.azure.net" || pay.Attributes["resource_group"] != "rg-payments" || pay.Attributes["access_model"] != "Azure roles" {
			t.Errorf("vault: %+v", pay)
		}
		var got []string
		for _, cr := range pay.Credentials {
			until := "none"
			if !cr.ExpiresAt.IsZero() {
				until = cr.ExpiresAt.Format(time.DateOnly)
			}
			got = append(got, strings.Join([]string{string(cr.Kind), cr.ExternalID, cr.DisplayName, until}, "|"))
		}
		day := func(n int) string { return today.AddDate(0, 0, n).Format(time.DateOnly) }
		want := []string{
			"certificate|certificates/checkout-tls|Checkout-TLS|" + day(20), // once, and not again as a secret and a key
			"stored_secret|secrets/sql-password|sql-password|" + day(6),
			"stored_secret|secrets/smtp-password|smtp-password|none",
			"stored_secret|secrets/old-api-key|old-api-key (turned off)|" + day(-30),
			"key|keys/invoice-signing|invoice-signing|" + day(355),
		}
		if !slices.Equal(got, want) {
			t.Errorf("page size %d:\n%s", size, strings.Join(got, "\n"))
		}
		if pay.Credentials[0].Thumbprint != "7CB8B7539D87BA7215357B9B9049DFF2D3FA59BA" {
			t.Errorf("thumbprint %s", pay.Credentials[0].Thumbprint)
		}
		if old := apps["contoso-legacy"]; len(old.Credentials) != 1 || old.Attributes["access_model"] != "Access policies" || old.Attributes["resource_group"] != "RG_Ältere(EU)" {
			t.Errorf("vault with access policies: %+v", old)
		}
	}
}

// Whatever cannot be read becomes a gap, so that nothing is taken to be deleted.
func TestDiscoverGaps(t *testing.T) {
	type sim = keyvaultsim.Sim
	for _, tc := range []struct {
		name, reason string
		gaps         int
		found        int // credentials in the first vault
		change       func(*sim)
	}{
		{"private vault", "private network", 1, 0, func(s *sim) { s.Vaults[0].Private = true }},
		{"firewall", "firewall refuses", 1, 0, func(s *sim) { s.Vaults[0].Refuses = "ForbiddenByFirewall" }},
		{"offline", "could not be reached", 1, 0, func(s *sim) { s.Vaults[0].Offline = true }},
		{"access policy that allows values", "secrets/get", 1, 5, func(s *sim) { s.Vaults[1].Policies = []string{"list", "get"} }},
		{"no access policy", "has none for Keyphoenix", 1, 5, func(s *sim) { s.Vaults[1].Policies = nil }},
		{"secrets refused", "ForbiddenByRbac", 2, 2, func(s *sim) { s.DataActions = s.DataActions[:1] }}, // the lists of certificates and keys still work
		{"strange name", "without a usable identifier", 1, 5, func(s *sim) {
			s.Vaults[0].Items["keys"] = append(s.Vaults[0].Items["keys"], keyvaultsim.Item{Name: "../secrets/x"})
		}},
		{"role without view of contents", "does not show what the vault holds", 2, 0, func(s *sim) { s.DataActions = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c, target := setup(t)
			tc.change(s)
			apps, gaps, err := discover(c, target)
			if err != nil || len(apps) != 3 || len(gaps) != tc.gaps || !strings.Contains(gaps[0].Reason, tc.reason) {
				t.Fatalf("%d vaults, gaps %+v, %v", len(apps), gaps, err)
			}
			if n := len(apps["contoso-payments"].Credentials); n != tc.found {
				t.Errorf("%d credentials, want %d", n, tc.found)
			}
			assertClean(t, gaps)
		})
	}
}

// Keyphoenix must not touch a vault whose secrets it could read.
func TestVaultWithExcessAccessIsNotContacted(t *testing.T) {
	s, c, target := setup(t)
	s.DataActions = append(slices.Clone(s.DataActions), "Microsoft.KeyVault/vaults/secrets/getSecret/action")
	_, gaps, err := discover(c, target)
	if err != nil || len(gaps) != 3 {
		t.Fatal(gaps, err)
	}
	for _, call := range s.Calls() {
		if strings.Contains(call, ".vault.azure.net") {
			t.Errorf("contacted: %s", call)
		}
	}
}

// Vaults that refuse Keyphoenix are gaps, however many there are.
func TestManyRefusalsDoNotEndTheScan(t *testing.T) {
	s, c, target := setup(t)
	for i := range 150 {
		s.Vaults = append(s.Vaults, &keyvaultsim.Vault{Name: fmt.Sprintf("closed-%d", i), Group: "rg", Refuses: "ForbiddenByFirewall"})
	}
	if apps, gaps, err := discover(c, target); err != nil || len(gaps) != 150 || len(apps) != 153 {
		t.Errorf("%d vaults, %d gaps, %v", len(apps), len(gaps), err)
	}
}

// While certificates cannot be read, their secrets and keys must not be listed
// as something of their own: they would seem deleted later.
func TestCertificatesThatCannotBeRead(t *testing.T) {
	s, c, target := setup(t)
	s.Vaults[0].NoCertificates = true
	apps, gaps, err := discover(c, target)
	if err != nil || len(gaps) != 1 {
		t.Fatal(gaps, err)
	}
	for _, cr := range apps["contoso-payments"].Credentials {
		if strings.HasSuffix(cr.ExternalID, "/checkout-tls") {
			t.Errorf("listed %s", cr.ExternalID)
		}
	}
}

func TestDeletedVaultIsNoGap(t *testing.T) {
	s, c, target := setup(t)
	s.Vaults[0].Hidden = true
	if apps, gaps, err := discover(c, target); err != nil || len(gaps) != 0 || len(apps) != 2 {
		t.Errorf("%d vaults, %v, %v", len(apps), gaps, err)
	}
}

func TestDiscoverFailures(t *testing.T) {
	s, c, target := setup(t)
	s.Broken = true
	var failure *connector.Failure
	if _, _, err := discover(c, target); !errors.As(err, &failure) || !strings.Contains(failure.Reason, "could not list any vault") {
		t.Errorf("an answer without a list: %v", err)
	}
	s.Broken, s.Certificate = false, nil
	if _, _, err := discover(c, target); !errors.As(err, &failure) || !strings.Contains(failure.Reason, "Upload the certificate") {
		t.Errorf("refused sign-in: %v", err)
	}
}

// A next-page link comes from the answer, so it could name any address.
func TestTokenStaysWithItsHost(t *testing.T) {
	for _, next := range []string{"https://evil.example/secrets", "http://contoso-payments.vault.azure.net/secrets", "https://x@contoso-payments.vault.azure.net/secrets",
		"https://contoso-payments.vault.azure.net:8443/secrets", "https://contoso-payments.vault.azure.net.evil.example/", "https://contoso-legacy.vault.azure.net/secrets",
		"https://contoso-payments.vault.azure.net/secrets/sql-password", "https://contoso-payments.vault.azure.net/keys/../secrets/sql-password"} {
		s, c, target := setup(t)
		s.Vaults = s.Vaults[:1]
		s.PageSize, s.Next = 2, next
		_, gaps, err := discover(c, target)
		if err != nil || len(gaps) != 1 || !strings.Contains(gaps[0].Reason, "does not trust") {
			t.Errorf("%s: %v, %v", next, gaps, err)
		}
	}
}

func TestEndlessPages(t *testing.T) {
	s, c, target := setup(t)
	s.Vaults = s.Vaults[:1]
	s.PageSize, s.Next = 1, "https://contoso-payments.vault.azure.net:443/secrets?api-version=2025-07-01&$skiptoken=1"
	s.Vaults[0].Items = map[string][]keyvaultsim.Item{"secrets": {{Name: "a"}, {Name: "b"}, {Name: "c"}}}
	if _, gaps, err := discover(c, target); err != nil || len(gaps) != 1 || !strings.Contains(gaps[0].Reason, "more pages") {
		t.Error(gaps, err)
	}
}

func TestVaultIdentifiers(t *testing.T) {
	const sub = keyvaultsim.Subscription
	id := func(group, name string) string {
		return "/subscriptions/" + sub + "/resourceGroups/" + group + "/providers/Microsoft.KeyVault/vaults/" + name
	}
	for _, tc := range []struct {
		id, name string
		want     bool
	}{
		{id("rg", "Good-Vault"), "good-vault", true},
		{strings.ToUpper(id("rg", "good-vault")), "good-vault", true},
		{id("rg", "good-vault"), "other", false},
		{id("..", "good-vault"), "good-vault", false},
		{id("a/b", "good-vault"), "good-vault", false},
		{id("rg", "evil.example"), "evil.example", false},
		{id("rg", "evil/x"), "evil/x", false},
		{strings.Replace(id("rg", "good-vault"), sub, keyvaultsim.TenantID, 1), "good-vault", false},
	} {
		v := vault{ID: tc.id, Name: tc.name}
		if v.usable(sub) != tc.want {
			t.Errorf("%s %s: not %v", tc.id, tc.name, tc.want)
		}
	}
	v := vault{Name: "good-vault"}
	for uri, ok := range map[string]bool{"https://good-vault.vault.azure.net/": true, "https://Good-Vault.vault.azure.net": true,
		"https://good-vault.vault.usgovcloudapi.net/": false, "https://evil.example/": false, "": false} {
		v.Properties.URI = uri
		if (v.unreachable() == "") != ok {
			t.Errorf("%q: %s", uri, v.unreachable())
		}
	}
}

// The real client must be made for exactly the host that is about to be read.
func TestClientsAreLimitedToTheirHost(t *testing.T) {
	s, _, target := setup(t)
	var asked [][]string
	c := &Connector{func(hosts ...string) *http.Client { asked = append(asked, hosts); return s.Client() }, sleep}
	if _, _, err := discover(c, target); err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"login.microsoftonline.com"}, {armHost}, {"contoso-payments.vault.azure.net"}, {"contoso-legacy.vault.azure.net"}, {"contoso-empty.vault.azure.net"}}
	if !slices.EqualFunc(asked, want, slices.Equal) {
		t.Errorf("%v", asked)
	}
}
