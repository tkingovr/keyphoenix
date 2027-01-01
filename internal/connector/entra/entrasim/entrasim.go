// Package entrasim imitates the parts of Microsoft's sign-in service and Graph
// that the Entra connector uses, for tests. It follows Microsoft's published
// documentation and has not been compared with a real tenant: a passing test
// shows that Keyphoenix behaves as designed, not that Microsoft does.
package entrasim

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Values that must never leave the connector. Tests search for them.
const (
	SecretHint  = "Zq9" // first characters of a client secret, as Graph returns them
	PrivateNote = "CANARY-provider-message"
	AccessToken = "CANARY-access-token"
)

const (
	graphID = "9f000000-0000-4000-8000-000000000001"
	// ObjectID is the service principal's own ID in the imitation tenant.
	ObjectID = "9f000000-0000-4000-8000-000000000002"
)

// Sim is one imitation tenant. It is an http.RoundTripper.
type Sim struct {
	TenantID, ClientID string
	Permissions        []string // application permissions granted to ClientID
	Premium            bool     // has Entra ID P1 or P2
	Roles              int      // Entra role assignments held by ClientID
	PageSize           int      // lists longer than this are sent in pages; 0 means one page
	Certificate        *x509.Certificate

	// Directory is what the tenant contains. Nil means Example().
	Directory *Directory
	// Fail, if set, decides the status of a Graph call by its path. 0 lets the
	// call through, and -1 breaks the connection.
	Fail func(path string) int

	mu       sync.Mutex
	calls    []string
	throttle int
}

// Client returns an HTTP client that reaches only the simulator.
func (s *Sim) Client() *http.Client { return &http.Client{Transport: s} }

// Throttle makes the next n Graph calls fail with 429.
func (s *Sim) Throttle(n int) { s.mu.Lock(); s.throttle = n; s.mu.Unlock() }

// Calls lists every request as "METHOD path".
func (s *Sim) Calls() []string { s.mu.Lock(); defer s.mu.Unlock(); return slices.Clone(s.calls) }

// RoundTrip implements http.RoundTripper.
func (s *Sim) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, r.Method+" "+r.URL.Host+r.URL.Path)
	var status int
	var body any
	header := http.Header{"Content-Type": {"application/json"}}
	switch r.URL.Host {
	case "login.microsoftonline.com":
		status, body = s.login(r)
	case "graph.microsoft.com":
		if s.throttle > 0 {
			s.throttle--
			header.Set("Retry-After", "1")
			status, body = graphErr(429, "TooManyRequests")
		} else if status = s.fail(r.URL.Path); status < 0 {
			return nil, errors.New("simulator: connection reset")
		} else if status > 0 {
			status, body = graphErr(status, "Simulated")
		} else {
			status, body = s.graph(r)
		}
	default:
		return nil, fmt.Errorf("simulator: unexpected host %s", r.URL.Host)
	}
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: header, Request: r,
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Body: io.NopCloser(bytes.NewReader(b)), ContentLength: int64(len(b))}, nil
}

// Object is a record as Graph would send it.
type Object = map[string]any

type obj = Object

// Directory holds a tenant's records. Owners and Assigned go by object ID.
// Keyphoenix's own service principal and Microsoft Graph's are always present.
type Directory struct {
	Applications, Principals []Object
	Owners, Assigned         map[string][]Object
	Grants                   []Object
}

func (s *Sim) fail(path string) int {
	if s.Fail == nil {
		return 0
	}
	return s.Fail(path)
}

func (s *Sim) login(r *http.Request) (int, any) {
	base := "https://login.microsoftonline.com/" + s.TenantID
	refuse := func(code string) (int, any) {
		return 400, obj{"error": "invalid_request", "error_description": code + ": " + PrivateNote}
	}
	if !strings.HasPrefix(r.URL.Path, "/"+s.TenantID+"/") {
		return refuse("AADSTS90002")
	}
	switch strings.TrimPrefix(r.URL.Path, "/"+s.TenantID) {
	case "/v2.0/.well-known/openid-configuration":
		return 200, obj{"authorization_endpoint": base + "/oauth2/v2.0/authorize", "token_endpoint": base + "/oauth2/v2.0/token", "issuer": base + "/v2.0"}
	case "/oauth2/v2.0/token":
		b, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(b))
		if form.Get("client_id") != s.ClientID {
			return refuse("AADSTS700016")
		}
		if form.Get("grant_type") != "client_credentials" || !strings.Contains(form.Get("scope"), "https://graph.microsoft.com/.default") {
			return refuse("AADSTS900144")
		}
		if !s.validAssertion(form.Get("client_assertion"), base+"/oauth2/v2.0/token") {
			return refuse("AADSTS700027")
		}
		return 200, obj{"token_type": "Bearer", "expires_in": 3599, "access_token": AccessToken}
	}
	return 404, obj{}
}

// validAssertion checks the signed statement a client sends instead of a password.
func (s *Sim) validAssertion(jwt, audience string) bool {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 || s.Certificate == nil {
		return false
	}
	var raw [3][]byte
	for i, p := range parts {
		b, err := base64.RawURLEncoding.DecodeString(p)
		if err != nil {
			return false
		}
		raw[i] = b
	}
	var head struct {
		Alg string `json:"alg"`
	}
	var claims struct {
		Aud, Iss, Sub string
		Exp           int64
	}
	if json.Unmarshal(raw[0], &head) != nil || json.Unmarshal(raw[1], &claims) != nil {
		return false
	}
	key, ok := s.Certificate.PublicKey.(*rsa.PublicKey)
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	return ok && head.Alg == "PS256" && rsa.VerifyPSS(key, crypto.SHA256, sum[:], raw[2], nil) == nil &&
		claims.Aud == audience && claims.Iss == s.ClientID && claims.Sub == s.ClientID && claims.Exp > time.Now().Unix()
}

func graphErr(status int, code string) (int, any) {
	return status, obj{"error": obj{"code": code, "message": PrivateNote, "innerError": obj{"request-id": "0"}}}
}

func (s *Sim) can(names ...string) bool {
	return slices.ContainsFunc(names, func(n string) bool { return slices.Contains(s.Permissions, n) })
}

func (s *Sim) graph(r *http.Request) (int, any) {
	if r.Header.Get("Authorization") != "Bearer "+AccessToken {
		return graphErr(401, "InvalidAuthenticationToken")
	}
	if r.Method != http.MethodGet {
		return graphErr(405, "Request_BadRequest")
	}
	denied := func() (int, any) { return graphErr(403, "Authorization_RequestDenied") }
	list := func(items ...obj) (int, any) {
		if items == nil {
			items = []obj{}
		}
		q := r.URL.Query()
		if q.Get("$top") == "1" && len(items) > 1 {
			items = items[:1]
		}
		skip, _ := strconv.Atoi(q.Get("$skiptoken"))
		items = items[min(skip, len(items)):]
		out := obj{}
		if s.PageSize > 0 && len(items) > s.PageSize {
			items = items[:s.PageSize]
			q.Set("$skiptoken", strconv.Itoa(skip+s.PageSize))
			out["@odata.nextLink"] = "https://graph.microsoft.com" + r.URL.Path + "?" + q.Encode()
		}
		out["value"] = pick(items, q.Get("$select"))
		return 200, out
	}
	apps := s.can("Application.Read.All", "Application.ReadWrite.All", "Directory.Read.All")
	self := "(appId='" + s.ClientID + "')"
	dir := s.Directory
	if dir == nil {
		dir = Example()
	}
	if m := related.FindStringSubmatch(r.URL.Path); m != nil {
		if !apps {
			return denied()
		}
		if m[2] == "owners" {
			return list(s.owners(dir.Owners[m[1]])...)
		}
		items := dir.Assigned[m[1]]
		if m[1] == graphID {
			for _, p := range s.Permissions {
				items = append(slices.Clone(items), obj{"appRoleId": RoleID(p), "principalId": ObjectID, "principalType": "ServicePrincipal",
					"principalDisplayName": "Keyphoenix", "resourceId": graphID, "resourceDisplayName": "Microsoft Graph"})
			}
		}
		return list(items...)
	}
	if m := single.FindStringSubmatch(r.URL.Path); m != nil {
		if !apps {
			return denied()
		}
		items := append(s.builtIn(), dir.Principals...)
		if m[1] == "applications" {
			items = dir.Applications
		}
		for _, o := range items {
			if o["id"] == m[2] {
				return 200, pick([]obj{o}, r.URL.Query().Get("$select"))[0]
			}
		}
		return graphErr(404, "Request_ResourceNotFound")
	}
	switch path := r.URL.Path; path {
	case "/v1.0/applications", "/v1.0/servicePrincipals",
		"/v1.0/applications/delta", "/v1.0/servicePrincipals/delta",
		"/v1.0/applications" + self + "/owners", "/v1.0/servicePrincipals" + self + "/owners",
		"/v1.0/servicePrincipals" + self + "/appRoleAssignedTo", "/v1.0/servicePrincipals" + self + "/appRoleAssignments",
		"/v1.0/servicePrincipals(appId='00000003-0000-0000-c000-000000000000')":
		if !apps {
			return denied()
		}
		switch {
		case path == "/v1.0/applications":
			return list(dir.Applications...)
		case path == "/v1.0/servicePrincipals":
			return list(append(s.builtIn(), dir.Principals...)...)
		case strings.HasSuffix(path, "/delta"):
			return 200, obj{"value": []obj{}, "@odata.deltaLink": "https://graph.microsoft.com" + path + "?$deltatoken=x"}
		case strings.HasSuffix(path, "/owners"):
			return list(obj{"@odata.type": "#microsoft.graph.user", "id": "u1", "displayName": nil})
		case strings.HasSuffix(path, "/appRoleAssignedTo"):
			return list()
		case strings.HasSuffix(path, "/appRoleAssignments"):
			var out []obj
			for _, p := range s.Permissions {
				out = append(out, obj{"appRoleId": RoleID(p), "resourceId": graphID, "resourceDisplayName": "Microsoft Graph"})
			}
			return list(out...)
		}
		return 200, s.builtIn()[0]
	case "/v1.0/servicePrincipals" + self:
		if !apps {
			return denied()
		}
		return 200, obj{"id": ObjectID, "appId": s.ClientID}
	case "/v1.0/roleManagement/directory/roleAssignments":
		if !s.can("RoleManagement.Read.Directory") {
			return denied()
		}
		if r.URL.Query().Get("$filter") != "principalId eq '"+ObjectID+"'" {
			return graphErr(400, "Request_UnsupportedQuery")
		}
		var out []obj
		for i := range s.Roles {
			out = append(out, obj{"id": fmt.Sprint("r", i), "principalId": ObjectID, "roleDefinitionId": "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3", "directoryScopeId": "/"})
		}
		return list(out...)
	case "/v1.0/users":
		if !s.can("User.Read.All", "Directory.Read.All") {
			return denied()
		}
		return list(obj{"id": "u1", "displayName": "Someone"})
	case "/v1.0/oauth2PermissionGrants":
		if !s.can("Directory.Read.All") {
			return denied()
		}
		return list(dir.Grants...)
	case "/v1.0/auditLogs/signIns":
		if !s.Premium {
			return graphErr(403, "Authentication_RequestFromNonPremiumTenantOrB2CTenant")
		}
		if !s.can("AuditLog.Read.All") {
			return denied()
		}
		return list()
	case "/v1.0/policies/defaultAppManagementPolicy":
		if !s.can("Policy.Read.All") {
			return denied()
		}
		return 200, obj{"id": "p", "isEnabled": false}
	case "/beta/reports/appCredentialSignInActivities":
		if !s.can("AuditLog.Read.All") {
			return denied()
		}
		return list()
	}
	return graphErr(404, "Request_ResourceNotFound")
}

// RoleID is the ID of a Microsoft Graph permission in the imitation tenant.
func RoleID(permission string) string {
	sum := sha256.Sum256([]byte(permission))
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

func pick(items []obj, sel string) []obj {
	if sel == "" {
		return items
	}
	out := make([]obj, len(items))
	for i, it := range items {
		out[i] = obj{}
		for _, f := range strings.Split(sel, ",") {
			if v, ok := it[f]; ok {
				out[i][f] = v
			}
		}
	}
	return out
}

var single = regexp.MustCompile(`^/v1\.0/(applications|servicePrincipals)/([0-9a-f-]{36})$`)

var related = regexp.MustCompile(`^/v1\.0/(?:applications|servicePrincipals)/([0-9a-f-]{36})/(owners|appRoleAssignedTo)$`)

// GraphID is the object ID of Microsoft Graph's service principal in the
// imitation tenant.
const GraphID = graphID

// graphPermissions exist in every tenant, besides those granted to ClientID.
var graphPermissions = []string{"Mail.Send", "User.Read.All"}

func (s *Sim) builtIn() []obj {
	names := slices.Clone(graphPermissions)
	for _, p := range s.Permissions {
		if !slices.Contains(names, p) {
			names = append(names, p)
		}
	}
	roles := []obj{}
	for _, p := range names {
		roles = append(roles, obj{"id": RoleID(p), "value": p})
	}
	return []obj{
		{"id": graphID, "appId": "00000003-0000-0000-c000-000000000000", "displayName": "Microsoft Graph", "servicePrincipalType": "Application",
			"appOwnerOrganizationId": "f8cdef31-a31e-4b4a-93e4-5f571e91255a", "accountEnabled": true, "appRoles": roles},
		{"id": ObjectID, "appId": s.ClientID, "displayName": "Keyphoenix", "servicePrincipalType": "Application",
			"appOwnerOrganizationId": s.TenantID, "accountEnabled": true},
	}
}

// owners hides names from an identity that may not read users, as Graph does.
func (s *Sim) owners(items []obj) []obj {
	if s.can("User.Read.All", "Directory.Read.All") {
		return items
	}
	out := make([]obj, len(items))
	for i, o := range items {
		out[i] = obj{"@odata.type": o["@odata.type"], "id": o["id"], "displayName": nil}
	}
	return out
}

// Object IDs in Example.
const (
	PayrollApp       = "a0000000-0000-4000-8000-000000000001"
	PayrollPrincipal = "a0000000-0000-4000-8000-000000000002"
	TravelPrincipal  = "a0000000-0000-4000-8000-000000000003"
	SurveyPrincipal  = "a0000000-0000-4000-8000-000000000004"
	ManagedPrincipal = "a0000000-0000-4000-8000-000000000005"
	StaffGroup       = "a0000000-0000-4000-8000-000000000006"
	Person           = "a0000000-0000-4000-8000-000000000007"
	PersonName       = "Example Owner"
	AssignedPerson   = "CANARY-assigned-person"
)

func key(id, thumb, name, from, until, kind, usage string) obj {
	return obj{"customKeyIdentifier": thumb, "displayName": name, "startDateTime": from, "endDateTime": until, "keyId": id, "type": kind, "usage": usage, "key": nil}
}

func password(id string, thumb any, name, from, until string) obj {
	return obj{"customKeyIdentifier": thumb, "displayName": name, "startDateTime": from, "endDateTime": until, "keyId": id, "hint": SecretHint, "secretText": nil}
}

// Thumbprints in the two forms Graph uses for customKeyIdentifier.
const (
	thumbOld    = "2iD8ppbE+D6Kmu1ZvjM2jtQh88E="                             // 20 bytes: DA20FCA6…
	hexOld      = "DA20FCA696C4F83E8A9AED59BE33368ED421F3C1"                 // thumbOld as people see it; from Microsoft's documentation
	thumbNew    = "MTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMQ==" // 40 characters: 1111…
	thumbClient = "AAECAwQFBgcICQoLDA0ODxAREhM="
)

// Example is a small tenant in the documented shape, with the known traps: a
// secret's hint, a SAML certificate that appears as three entries, and names
// that Graph leaves out.
func Example() *Directory {
	const own = "11111111-1111-4111-8111-111111111111"
	return &Directory{
		Applications: []obj{{
			"id": PayrollApp, "appId": "c0000000-0000-4000-8000-000000000001", "displayName": "Payroll", "createdDateTime": "2025-01-01T00:00:00Z",
			"keyCredentials":      []obj{key("b0000000-0000-4000-8000-000000000002", thumbClient, "CN=payroll", "2026-01-01T00:00:00Z", "2027-06-01T00:00:00Z", "AsymmetricX509Cert", "Verify")},
			"passwordCredentials": []obj{password("b0000000-0000-4000-8000-000000000001", nil, "nightly", "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z")},
		}},
		Principals: []obj{
			{"id": PayrollPrincipal, "appId": "c0000000-0000-4000-8000-000000000001", "displayName": "Payroll", "servicePrincipalType": "Application",
				"appOwnerOrganizationId": own, "accountEnabled": true, "appRoles": []obj{{"id": RoleID("Pay.Read"), "value": "Pay.Read"}}},
			{"id": TravelPrincipal, "appId": "c0000000-0000-4000-8000-000000000002", "displayName": "Travel", "servicePrincipalType": "Application",
				"appOwnerOrganizationId": own, "accountEnabled": true, "preferredSingleSignOnMode": "saml",
				"preferredTokenSigningKeyThumbprint": hexOld,
				"keyCredentials": []obj{
					key("b0000000-0000-4000-8000-000000000011", thumbOld, "CN=Travel", "2024-01-01T00:00:00Z", "2027-01-01T00:00:00Z", "X509CertAndPassword", "Sign"),
					key("b0000000-0000-4000-8000-000000000012", thumbOld, "CN=Travel", "2024-01-01T00:00:00Z", "2027-01-01T00:00:00Z", "AsymmetricX509Cert", "Verify"),
					key("b0000000-0000-4000-8000-000000000013", thumbNew, "CN=Travel", "2026-12-01T00:00:00Z", "2029-12-01T00:00:00Z", "X509CertAndPassword", "Sign"),
					key("b0000000-0000-4000-8000-000000000014", thumbNew, "CN=Travel", "2026-12-01T00:00:00Z", "2029-12-01T00:00:00Z", "AsymmetricX509Cert", "Verify")},
				"passwordCredentials": []obj{
					password("b0000000-0000-4000-8000-000000000011", thumbOld, "CN=Travel", "2024-01-01T00:00:00Z", "2027-01-01T00:00:00Z"),
					password("b0000000-0000-4000-8000-000000000013", thumbNew, "CN=Travel", "2026-12-01T00:00:00Z", "2029-12-01T00:00:00Z")}},
			{"id": SurveyPrincipal, "appId": "c0000000-0000-4000-8000-000000000003", "displayName": "Survey", "servicePrincipalType": "Application",
				"appOwnerOrganizationId": "d0000000-0000-4000-8000-000000000001", "accountEnabled": false, "preferredSingleSignOnMode": nil},
			{"id": ManagedPrincipal, "appId": "c0000000-0000-4000-8000-000000000004", "displayName": "vm-1", "servicePrincipalType": "ManagedIdentity",
				"keyCredentials": []obj{key("b0000000-0000-4000-8000-000000000021", thumbClient, "CN=vm-1", "2026-12-01T00:00:00Z", "2027-03-01T00:00:00Z", "AsymmetricX509Cert", "Verify")}},
		},
		Owners: map[string][]obj{
			PayrollApp: {{"@odata.type": "#microsoft.graph.user", "id": Person, "displayName": PersonName, "mail": PrivateNote}},
		},
		Assigned: map[string][]obj{
			graphID: {{"appRoleId": RoleID("Mail.Send"), "principalId": PayrollPrincipal, "principalType": "ServicePrincipal", "principalDisplayName": "Payroll"},
				{"appRoleId": RoleID("User.Read.All"), "principalId": PayrollPrincipal, "principalType": "ServicePrincipal", "principalDisplayName": "Payroll"}},
			PayrollPrincipal: {{"appRoleId": RoleID("Pay.Read"), "principalId": ManagedPrincipal, "principalType": "ServicePrincipal", "principalDisplayName": "vm-1"}},
			TravelPrincipal: {{"appRoleId": "00000000-0000-0000-0000-000000000000", "principalId": StaffGroup, "principalType": "Group", "principalDisplayName": "Staff"},
				{"appRoleId": "00000000-0000-0000-0000-000000000000", "principalId": Person, "principalType": "User", "principalDisplayName": AssignedPerson}},
		},
		Grants: []obj{{"clientId": SurveyPrincipal, "resourceId": graphID, "consentType": "AllPrincipals", "scope": " User.Read openid"}},
	}
}
