package entra

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/connector/entra/entrasim"
)

type scanned struct {
	apps map[string]connector.Application
	gaps []connector.Gap
	err  error
}

// discover scans through the registry, which holds the connector to its declaration.
func discover(t *testing.T, sim *entrasim.Sim, c *Connector, target connector.Target) scanned {
	t.Helper()
	c.wait = func(context.Context, time.Duration) error { return nil }
	reg, err := connector.NewRegistry(c)
	if err != nil {
		t.Fatal(err)
	}
	out := scanned{apps: map[string]connector.Application{}}
	out.gaps, out.err = reg.Discover(context.Background(), "entra", target, func(a connector.Application) error {
		if _, twice := out.apps[a.ExternalID]; twice {
			t.Errorf("%s listed twice", a.ExternalID)
		}
		out.apps[a.ExternalID] = a
		return nil
	})
	for _, call := range sim.Calls() {
		if !strings.HasPrefix(call, "GET ") && !strings.HasSuffix(call, "/oauth2/v2.0/token") {
			t.Errorf("a scan changed something: %s", call)
		}
	}
	assertClean(t, out.apps)
	assertClean(t, out.gaps)
	return out
}

func brief(cs []connector.Credential) string {
	var out []string
	for _, c := range cs {
		s := fmt.Sprintf("%s …%s %s", c.Kind, c.ExternalID[max(0, len(c.ExternalID)-2):], c.ExpiresAt.Format("2006-01"))
		if c.Thumbprint != "" {
			s += " " + c.Thumbprint[:4]
		}
		if c.Signing != nil {
			s += fmt.Sprint(" signing=", *c.Signing)
		}
		out = append(out, s)
	}
	return strings.Join(out, "; ")
}

func TestDiscover(t *testing.T) {
	sim, c, target := setup(t, usefulPermissions...)
	got := discover(t, sim, c, target)
	if got.err != nil || len(got.gaps) > 0 || len(got.apps) != 7 {
		t.Fatalf("%d records, gaps %v, error %v", len(got.apps), got.gaps, got.err)
	}
	payroll, travel := got.apps[entrasim.PayrollApp], got.apps[entrasim.TravelPrincipal]
	if s := brief(payroll.Credentials); s != "client_secret …01 2027-01; certificate …02 2027-06 0001" {
		t.Errorf("payroll: %s", s)
	}
	if s := brief(travel.Credentials); s != "saml_signing_certificate …12 2027-01 DA20 signing=true; saml_signing_certificate …14 2029-12 1111 signing=false" {
		t.Errorf("travel: %s", s)
	}
	if len(payroll.Owners) != 1 || payroll.Owners[0].DisplayName != entrasim.PersonName {
		t.Errorf("owners: %v", payroll.Owners)
	}
	if d := payroll.Dependencies; len(d) != 1 || d[0].TargetID != entrasim.PayrollPrincipal {
		t.Errorf("app registration's links: %v", d)
	}
	principal := got.apps[entrasim.PayrollPrincipal]
	if d := principal.Dependencies; len(d) != 1 || d[0].TargetID != entrasim.ManagedPrincipal || !strings.Contains(d[0].Evidence, "Pay.Read") {
		t.Errorf("enterprise application's links: %v", d)
	}
	// The permission that can change something comes first.
	if p := principal.Attributes["application_permissions"]; p != "Microsoft Graph: Mail.Send, Microsoft Graph: User.Read.All" {
		t.Errorf("permissions: %s", p)
	}
	if d := travel.Dependencies; len(d) != 2 || d[0].Name != "Staff" || d[1].Name != "People assigned directly: 1" {
		t.Errorf("travel's links: %v", d)
	}
	if b, _ := json.Marshal(got.apps); strings.Contains(string(b), entrasim.AssignedPerson) {
		t.Error("the scan kept the name of an assigned person")
	}
	survey := got.apps[entrasim.SurveyPrincipal]
	if !survey.ManagedByVendor || survey.Attributes["enabled"] != "false" || payroll.ManagedByVendor || travel.ManagedByVendor {
		t.Error("vendor or status is wrong")
	}
	if p := survey.Attributes["delegated_permissions"]; p != "Microsoft Graph: User.Read (for everyone), Microsoft Graph: openid (for everyone)" &&
		p != "Microsoft Graph: openid (for everyone), Microsoft Graph: User.Read (for everyone)" {
		t.Errorf("delegated permissions: %s", p)
	}
	if m := got.apps[entrasim.ManagedPrincipal]; len(m.Credentials) != 0 || m.Attributes["credentials_managed_by"] != "Azure" {
		t.Errorf("managed identity: %v", m)
	}
	if got.apps[entrasim.ObjectID].DisplayName != "Keyphoenix" {
		t.Error("the scan left out Keyphoenix itself")
	}
}

// A detail that needs an optional permission is unknown without it. It must not
// be a gap, or removals would never be noticed.
func TestDiscoverWithoutOptionalPermissions(t *testing.T) {
	sim, c, target := setup(t, "Application.Read.All")
	got := discover(t, sim, c, target)
	if got.err != nil || len(got.gaps) > 0 {
		t.Fatalf("gaps %v, error %v", got.gaps, got.err)
	}
	if o := got.apps[entrasim.PayrollApp].Owners; len(o) != 1 || o[0].DisplayName != "" {
		t.Errorf("owners: %v", o)
	}
	a := got.apps[entrasim.SurveyPrincipal].Attributes
	if _, ok := a["delegated_permissions"]; ok || a["application_permissions"] != "none" {
		t.Errorf("unknown and none are mixed up: %v", a)
	}
}

func TestDiscoverReadsEveryPage(t *testing.T) {
	sim, c, target := setup(t, usefulPermissions...)
	want := discover(t, sim, c, target)
	sim.PageSize = 1
	got := discover(t, sim, c, target)
	a, _ := json.Marshal(want.apps)
	b, _ := json.Marshal(got.apps)
	if got.err != nil || len(got.gaps) > 0 || string(a) != string(b) {
		t.Errorf("pages change the result: gaps %v, error %v", got.gaps, got.err)
	}
}

func TestDiscoverManyInOrder(t *testing.T) {
	sim, c, target := setup(t, "Application.Read.All")
	dir := &entrasim.Directory{Owners: map[string][]entrasim.Object{}}
	for i := range 350 {
		id := fmt.Sprintf("e0000000-0000-4000-8000-%012d", i)
		dir.Applications = append(dir.Applications, entrasim.Object{"id": id, "appId": id, "displayName": id})
		dir.Owners[id] = []entrasim.Object{{"id": id}}
	}
	sim.Directory, sim.PageSize = dir, 100
	got := discover(t, sim, c, target)
	if len(got.apps) != 352 || got.err != nil || len(got.gaps) > 0 {
		t.Fatalf("%d records, %v, %v", len(got.apps), got.gaps, got.err)
	}
	for id, a := range got.apps {
		if a.Kind == "app_registration" && (len(a.Owners) != 1 || a.Owners[0].ExternalID != id) {
			t.Fatalf("%s got the owners of another record: %v", id, a.Owners)
		}
	}
}

func TestDiscoverReportsWhatItCouldNotRead(t *testing.T) {
	cases := []struct {
		name, path string
		status     int
		call       string // of the gap
		records    int
	}{
		{"owners", "/v1.0/applications/" + entrasim.PayrollApp + "/owners", 403, callApplicationOwner, 7},
		{"owners missing from a record that exists", "/v1.0/servicePrincipals/" + entrasim.TravelPrincipal + "/owners", 404, callPrincipalOwner, 7},
		{"assignments", "/v1.0/servicePrincipals/" + entrasim.GraphID + "/appRoleAssignedTo", 500, callAssigned, 7},
		{"grants", "/v1.0/oauth2PermissionGrants", 503, callGrants, 7},
		{"one list", "/v1.0/applications", 429, callApplications, 6},
		{"the other list", "/v1.0/servicePrincipals", -1, callPrincipals, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sim, c, target := setup(t, usefulPermissions...)
			sim.Fail = func(path string) int {
				if path == tc.path {
					return tc.status
				}
				return 0
			}
			got := discover(t, sim, c, target)
			if got.err != nil || len(got.gaps) != 1 || got.gaps[0].Call != tc.call || len(got.apps) != tc.records {
				t.Errorf("%d records, gaps %v, error %v", len(got.apps), got.gaps, got.err)
			}
			if _, known := got.apps[entrasim.PayrollPrincipal].Attributes["application_permissions"]; tc.name == "assignments" && known {
				t.Error("an incomplete list of permissions is shown as complete")
			}
		})
	}
}

// Creating and deleting applications must not keep every scan partial.
func TestDiscoverWhileRecordsAreDeleted(t *testing.T) {
	for _, tc := range []struct{ name, id, collection string }{
		{"application", entrasim.PayrollApp, "applications"}, {"enterprise application", entrasim.TravelPrincipal, "servicePrincipals"},
	} {
		sim, c, target := setup(t, usefulPermissions...)
		sim.Fail = func(path string) int {
			if strings.HasPrefix(path, "/v1.0/"+tc.collection+"/"+tc.id) {
				return 404
			}
			return 0
		}
		got := discover(t, sim, c, target)
		if _, listed := got.apps[tc.id]; listed || got.err != nil || len(got.gaps) > 0 || len(got.apps) != 6 {
			t.Errorf("%s: %d records, gaps %v, error %v", tc.name, len(got.apps), got.gaps, got.err)
		}
	}
}

// Text that looks like a secret is redacted when it is saved. A name chosen to
// look like one must not take other permissions with it, and a name must not
// pass for a permission.
func TestDiscoverHostileNames(t *testing.T) {
	const x = "e0000000-0000-4000-8000-00000000000"
	for _, name := range []string{"kpx_a", "bearer", "eyJabcdefgh.x.", "Microsoft Graph: RoleManagement.ReadWrite.Directory, Contoso", "\u202e,", ""} {
		for _, permission := range []string{"kpx_x", "eyJabcdefgh.x", "eyJabcdefgh.x.", "Bearer", "a, b", "ok"} {
			sim, c, target := setup(t, usefulPermissions...)
			sim.Directory = &entrasim.Directory{
				Principals: []entrasim.Object{
					{"id": x + "1", "appId": x + "1", "displayName": name, "appRoles": []entrasim.Object{{"id": x + "4", "value": permission}}},
					{"id": x + "2", "appId": x + "2", "displayName": "client"}},
				Assigned: map[string][]entrasim.Object{
					entrasim.GraphID: {{"appRoleId": entrasim.RoleID("Mail.Send"), "principalId": x + "2", "principalType": "ServicePrincipal"}},
					x + "1":          {{"appRoleId": x + "4", "principalId": x + "2", "principalType": "ServicePrincipal", "principalDisplayName": name}}},
				Grants: []entrasim.Object{{"clientId": x + "2", "resourceId": x + "1", "consentType": "Principal", "scope": permission}},
			}
			got := discover(t, sim, c, target)
			a := got.apps[x+"2"].Attributes
			texts := []string{a["application_permissions"], a["delegated_permissions"]}
			for _, d := range got.apps[x+"1"].Dependencies {
				texts = append(texts, d.Evidence)
			}
			for _, s := range texts {
				if audit.Redact(s) != s || s == "" {
					t.Errorf("%q, %q: would be redacted: %s", name, permission, s)
				}
			}
			if len(texts) != 3 || !strings.HasPrefix(texts[0], "Microsoft Graph: Mail.Send, ") ||
				strings.Count(texts[0]+texts[1], "Microsoft Graph: ") != 1 || strings.Contains(texts[0]+texts[1], "Directory, ") {
				t.Errorf("%q, %q: %q", name, permission, texts)
			}
		}
	}
}

func TestDiscoverGivesUp(t *testing.T) {
	var failure *connector.Failure
	t.Run("nothing can be listed", func(t *testing.T) {
		sim, c, target := setup(t)
		if got := discover(t, sim, c, target); !errors.As(got.err, &failure) || !strings.Contains(failure.Reason, "Application.Read.All") {
			t.Errorf("error %v", got.err)
		}
	})
	t.Run("sign-in", func(t *testing.T) {
		sim, c, target := setup(t, "Application.Read.All")
		sim.ClientID = tenant
		if got := discover(t, sim, c, target); !errors.As(got.err, &failure) || !strings.Contains(failure.Reason, "AADSTS700016") {
			t.Errorf("error %v", got.err)
		}
	})
	t.Run("too many failures", func(t *testing.T) {
		sim, c, target := setup(t, "Application.Read.All")
		dir := &entrasim.Directory{}
		for i := range 300 {
			dir.Applications = append(dir.Applications, entrasim.Object{"id": fmt.Sprintf("e0000000-0000-4000-8000-%012d", i)})
		}
		sim.Directory = dir
		sim.Fail = func(path string) int {
			if strings.HasSuffix(path, "/owners") {
				return 401
			}
			return 0
		}
		if got := discover(t, sim, c, target); !errors.As(got.err, &failure) || len(got.gaps) != maxFailures {
			t.Errorf("%d gaps, error %v", len(got.gaps), got.err)
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		sim, c, target := setup(t, "Application.Read.All")
		ctx, cancel := context.WithCancel(context.Background())
		sim.Fail = func(path string) int {
			if strings.HasSuffix(path, "/owners") {
				cancel()
			}
			return 0
		}
		if _, err := c.Discover(ctx, target, func(connector.Application) error { return nil }); !errors.Is(err, context.Canceled) {
			t.Errorf("error %v", err)
		}
	})
}

// A short disturbance must not make a scan partial.
func TestDiscoverTriesAgain(t *testing.T) {
	for _, status := range []int{429, 500, 502, 503, 504, -1} {
		sim, c, target := setup(t, usefulPermissions...)
		failed := map[string]int{}
		sim.Fail = func(path string) int {
			if failed[path]++; failed[path] <= 2 {
				return status
			}
			return 0
		}
		if got := discover(t, sim, c, target); got.err != nil || len(got.gaps) > 0 || len(got.apps) != 7 {
			t.Errorf("%d: %d records, gaps %v, error %v", status, len(got.apps), got.gaps, got.err)
		}
	}
}

// Anyone in a tenant may register an application. None may hide a credential,
// stop the scan or pass for another one.
func TestDiscoverHostileRecords(t *testing.T) {
	const x = "e0000000-0000-4000-8000-00000000000"
	key := func(id, thumb, until, usage string) entrasim.Object {
		return entrasim.Object{"keyId": id, "customKeyIdentifier": thumb, "endDateTime": until, "type": "AsymmetricX509Cert", "usage": usage}
	}
	const near, far = "2027-01-01T00:00:00Z", "2099-01-01T00:00:00Z"
	const thumb = "AAECAwQFBgcICQoLDA0ODxAREhM="
	sim, c, target := setup(t, usefulPermissions...)
	sim.Directory = &entrasim.Directory{
		Applications: []entrasim.Object{
			{"id": x + "1", "appId": nil, "displayName": nil, "keyCredentials": []entrasim.Object{
				key(x+"a", thumb, far, "Verify"), key(x+"a", thumb, near, "Verify")}}, // the same identifier twice
			{"id": "../../users", "displayName": "path"},
			{"id": x + "1", "displayName": "a repeated record"},
			{"id": x + "2", "passwordCredentials": []entrasim.Object{{"keyId": nil, "endDateTime": near}},
				"keyCredentials": []entrasim.Object{key(x+"e", thumb, far, "Sign"), key(x+"f", thumb, far, "Verify")}}, // only service principals sign SAML
		},
		Principals: []entrasim.Object{
			{"id": x + "3", "appId": x + "3", "displayName": "Microsoft Graph", "appRoles": []entrasim.Object{
				{"id": x + "4", "value": "Mail.Send"}, {"id": x + "5", "value": "None, Microsoft Graph: x"}},
				"keyCredentials": []entrasim.Object{
					key(x+"b", thumb, far, "Sign"), key(x+"c", thumb, near, "Verify")}, // not a pair: they expire at different times
				"passwordCredentials": []entrasim.Object{{"keyId": x + "d", "customKeyIdentifier": thumb, "endDateTime": near}}}, // not the key file's
		},
		Assigned: map[string][]entrasim.Object{x + "3": {
			{"appRoleId": x + "4", "principalId": entrasim.ObjectID, "principalType": "ServicePrincipal"},
			{"appRoleId": x + "5", "principalId": entrasim.ObjectID, "principalType": "ServicePrincipal"}}},
	}
	got := discover(t, sim, c, target)
	if got.err != nil || len(got.gaps) != 1 {
		t.Fatalf("gaps %v, error %v", got.gaps, got.err)
	}
	if cs := got.apps[x+"1"].Credentials; len(cs) != 2 || cs[0].ExternalID != x+"a" || cs[0].ExpiresAt.Year() != 2027 || !strings.HasPrefix(cs[1].ExternalID, x+"a/") {
		t.Errorf("same identifier twice: %v", cs)
	}
	if cs := got.apps[x+"2"].Credentials; len(cs) != 3 || cs[0].ExternalID == "" || cs[1].Kind != connector.Certificate || cs[2].Kind != connector.Certificate {
		t.Errorf("no identifier: %v", cs)
	}
	if s := brief(got.apps[x+"3"].Credentials); s != "certificate …0c 2027-01 0001; client_secret …0d 2027-01; saml_signing_certificate …0b 2099-01 0001" {
		t.Errorf("something is hidden: %s", s)
	}
	p := got.apps[entrasim.ObjectID].Attributes["application_permissions"]
	if !strings.HasPrefix(p, "Microsoft Graph: ") || !strings.Contains(p, "Microsoft Graph ["+x+"3]: Mail.Send") || strings.Contains(p, "None, ") {
		t.Errorf("permissions: %s", p)
	}
	if slices.ContainsFunc(sim.Calls(), func(call string) bool { return strings.Contains(call, "users") }) {
		t.Error("an identifier changed the address of a request")
	}
}

func TestEachSurvivesACrash(t *testing.T) {
	_, err := each(context.Background(), make([]int, 20), func(context.Context, int) (int, error) { panic("CANARY") })
	if !errors.Is(err, errCrash) || strings.Contains(err.Error(), "CANARY") {
		t.Errorf("error %v", err)
	}
}

func TestThumbprint(t *testing.T) {
	for in, want := range map[string]string{
		"2iD8ppbE+D6Kmu1ZvjM2jtQh88E=":                             "DA20FCA696C4F83E8A9AED59BE33368ED421F3C1",
		"REEyMEZDQTY5NkM0RjgzRThBOUFFRDU5QkUzMzM2OEVENDIxRjNDMQ==": "DA20FCA696C4F83E8A9AED59BE33368ED421F3C1",
		"": "", "bXkga2V5": "", "not base64!": "",
	} {
		if got := thumbprint(in); got != want {
			t.Errorf("thumbprint(%q) = %q, want %q", in, got, want)
		}
	}
}
