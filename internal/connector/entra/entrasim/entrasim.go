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
	"fmt"
	"io"
	"net/http"
	"net/url"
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

type obj = map[string]any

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
			return list(application)
		case path == "/v1.0/servicePrincipals":
			return list(samlApp)
		case strings.HasSuffix(path, "/delta"):
			return 200, obj{"value": []obj{}, "@odata.deltaLink": "https://graph.microsoft.com" + path + "?$deltatoken=x"}
		case strings.HasSuffix(path, "/owners"):
			return list(obj{"@odata.type": "#microsoft.graph.user", "id": "u1", "displayName": nil})
		case strings.HasSuffix(path, "/appRoleAssignedTo"):
			return list()
		case strings.HasSuffix(path, "/appRoleAssignments"):
			var out []obj
			for _, p := range s.Permissions {
				out = append(out, obj{"appRoleId": roleID(p), "resourceId": graphID, "resourceDisplayName": "Microsoft Graph"})
			}
			return list(out...)
		}
		roles := []obj{}
		for _, p := range s.Permissions {
			roles = append(roles, obj{"id": roleID(p), "value": p})
		}
		return 200, obj{"id": graphID, "appRoles": roles}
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
	case "/v1.0/servicePrincipals" + self + "/oauth2PermissionGrants":
		if !s.can("Directory.Read.All") {
			return denied()
		}
		return list()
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

func roleID(permission string) string {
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

// Two records in the documented shape, with both known traps: a secret's hint,
// and the password entry that belongs to a SAML certificate's key file.
var (
	application = obj{
		"id": "a1", "appId": "c1", "displayName": "Payroll", "createdDateTime": "2025-01-01T00:00:00Z",
		"keyCredentials": []obj{},
		"passwordCredentials": []obj{{"customKeyIdentifier": nil, "displayName": "nightly", "endDateTime": "2027-01-01T00:00:00Z",
			"hint": SecretHint, "keyId": "k1", "secretText": nil, "startDateTime": "2026-01-01T00:00:00Z"}},
	}
	samlApp = obj{
		"id": "s1", "appId": "c2", "displayName": "Travel", "servicePrincipalType": "Application",
		"appOwnerOrganizationId": "t1", "preferredSingleSignOnMode": "saml", "preferredTokenSigningKeyThumbprint": "AB12",
		"keyCredentials": []obj{
			{"customKeyIdentifier": "qxI=", "displayName": "CN=Travel", "endDateTime": "2027-01-01T00:00:00Z", "keyId": "k2",
				"startDateTime": "2024-01-01T00:00:00Z", "type": "X509CertAndPassword", "usage": "Sign", "key": nil},
			{"customKeyIdentifier": "qxI=", "displayName": "CN=Travel", "endDateTime": "2027-01-01T00:00:00Z", "keyId": "k3",
				"startDateTime": "2024-01-01T00:00:00Z", "type": "AsymmetricX509Cert", "usage": "Verify", "key": nil}},
		"passwordCredentials": []obj{{"customKeyIdentifier": "qxI=", "displayName": "CN=Travel", "endDateTime": "2027-01-01T00:00:00Z",
			"hint": SecretHint, "keyId": "k2", "secretText": nil, "startDateTime": "2024-01-01T00:00:00Z"}},
	}
)
