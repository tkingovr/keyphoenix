// Package keyvaultsim imitates the parts of Microsoft's sign-in service, Azure
// Resource Manager and Azure Key Vault that the connector uses, for tests. It
// follows Microsoft's published documentation and has not been compared with a
// real subscription: a passing test shows that Keyphoenix behaves as designed,
// not that Azure does.
package keyvaultsim

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Identifiers of the imitation tenant.
const (
	TenantID     = "7a000000-0000-4000-8000-000000000001"
	ClientID     = "7a000000-0000-4000-8000-000000000002"
	ObjectID     = "7a000000-0000-4000-8000-000000000003" // the application's service principal
	Subscription = "7a000000-0000-4000-8000-000000000004"
)

// Canary marks values that must never leave the connector. Tests search for it.
const Canary = "CANARY"

// What Microsoft's role Key Vault Reader allows.
var (
	ReaderActions = []string{"Microsoft.Authorization/*/read", "Microsoft.Insights/alertRules/*", "Microsoft.Resources/subscriptions/resourceGroups/read",
		"Microsoft.Support/*", "Microsoft.KeyVault/checkNameAvailability/read", "Microsoft.KeyVault/deletedVaults/read",
		"Microsoft.KeyVault/locations/*/read", "Microsoft.KeyVault/vaults/*/read", "Microsoft.KeyVault/operations/read"}
	ReaderDataActions = []string{"Microsoft.KeyVault/vaults/*/read", "Microsoft.KeyVault/vaults/secrets/readMetadata/action"}
)

// Item is a secret, key or certificate.
type Item struct {
	Name       string
	From, Till time.Time // zero if not set
	Disabled   bool
	Managed    bool
}

// Vault is one vault.
type Vault struct {
	Name, Group string
	// Policies turns on access policies in place of Azure roles, and holds what
	// they allow ObjectID, such as "list". Nil means that there is none for it.
	UsesPolicies   bool
	Policies       []string
	Private        bool   // public network access is turned off
	Refuses        string // inner code of a refusal by the network
	Offline        bool   // no connection can be made
	Hidden         bool   // listed, but deleted a moment later
	NoCertificates bool   // refuses only the list of certificates
	// Items by collection: certificates, secrets and keys.
	Items map[string][]Item
}

// Sim is one imitation tenant with one subscription. It is an http.RoundTripper.
type Sim struct {
	Certificate          *x509.Certificate
	Actions, DataActions []string // what ClientID's roles allow; without Actions it sees no vault
	Vaults               []*Vault
	PageSize             int // lists longer than this are sent in pages; 0 means 25
	// Next replaces the address of every next page, to imitate a hostile one.
	Next string
	// Broken sends an answer without a list.
	Broken bool

	mu       sync.Mutex
	calls    []string
	throttle int
}

// New returns an imitation with a few vaults, and with the role Key Vault Reader.
func New(today time.Time) *Sim {
	day := func(n int) time.Time { return today.AddDate(0, 0, n) }
	return &Sim{Actions: ReaderActions, DataActions: ReaderDataActions, Vaults: []*Vault{
		{Name: "Contoso-Payments", Group: "rg-payments", Items: map[string][]Item{
			"certificates": {{Name: "Checkout-TLS", From: day(-345), Till: day(20)}},
			"secrets": {{Name: "Checkout-TLS", From: day(-345), Till: day(20), Managed: true}, {Name: "sql-password", Till: day(6)},
				{Name: "smtp-password"}, {Name: "old-api-key", Till: day(-30), Disabled: true}},
			"keys": {{Name: "Checkout-TLS", From: day(-345), Till: day(20), Managed: true}, {Name: "invoice-signing", From: day(-10), Till: day(355)}}}},
		{Name: "contoso-legacy", Group: "RG_Ältere(EU)", UsesPolicies: true, Policies: []string{"list"}, Items: map[string][]Item{
			"secrets": {{Name: "ftp-password", Till: day(80)}}}},
		{Name: "contoso-empty", Group: "rg-new"},
	}}
}

// Client returns an HTTP client that reaches only the simulator.
func (s *Sim) Client() *http.Client { return &http.Client{Transport: s} }

// Throttle makes the next n calls after the sign-in fail with 429.
func (s *Sim) Throttle(n int) { s.mu.Lock(); s.throttle = n; s.mu.Unlock() }

// Calls lists every request as "METHOD host/path".
func (s *Sim) Calls() []string { s.mu.Lock(); defer s.mu.Unlock(); return slices.Clone(s.calls) }

type obj = map[string]any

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
	name, isVault := strings.CutSuffix(r.URL.Host, ".vault.azure.net")
	i := slices.IndexFunc(s.Vaults, func(v *Vault) bool { return strings.ToLower(v.Name) == name })
	switch {
	case r.URL.Host == "login.microsoftonline.com":
		status, body = s.login(r)
	case r.URL.Host != "management.azure.com" && !isVault:
		return nil, fmt.Errorf("simulator: unexpected host %s", r.URL.Host)
	case isVault && (i < 0 || s.Vaults[i].Offline || s.Vaults[i].Hidden):
		return nil, errors.New("simulator: no such host")
	case s.throttle > 0:
		s.throttle--
		header.Set("Retry-After", "1")
		status, body = refuse(429, "Throttled", "")
	case r.Method != http.MethodGet:
		status, body = refuse(405, "MethodNotAllowed", "")
	case isVault:
		status, body = s.vault(r, s.Vaults[i])
	default:
		status, body = s.arm(r)
	}
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: header, Request: r,
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Body: io.NopCloser(bytes.NewReader(b)), ContentLength: int64(len(b))}, nil
}

func refuse(status int, code, inner string) (int, any) {
	e := obj{"code": code, "message": Canary + "-provider-message"}
	if inner != "" {
		e["innererror"] = obj{"code": inner}
	}
	return status, obj{"error": e}
}

// token returns an access token for one service. Only its middle part can be read.
func token(service string) string {
	claims, _ := json.Marshal(obj{"aud": service, "oid": ObjectID, "note": Canary})
	return "e30." + base64.RawURLEncoding.EncodeToString(claims) + "." + Canary + "-signature"
}

func (s *Sim) login(r *http.Request) (int, any) {
	base := "https://login.microsoftonline.com/" + TenantID
	no := func(code string) (int, any) {
		return 400, obj{"error": "invalid_request", "error_description": code + ": " + Canary}
	}
	switch r.URL.Path {
	case "/" + TenantID + "/v2.0/.well-known/openid-configuration":
		return 200, obj{"authorization_endpoint": base + "/oauth2/v2.0/authorize", "token_endpoint": base + "/oauth2/v2.0/token", "issuer": base + "/v2.0"}
	case "/" + TenantID + "/oauth2/v2.0/token":
		b, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(b))
		if form.Get("client_id") != ClientID {
			return no("AADSTS700016")
		}
		_, err := jwt.Parse(form.Get("client_assertion"), func(*jwt.Token) (any, error) {
			if s.Certificate == nil {
				return nil, errors.New("no certificate")
			}
			return s.Certificate.PublicKey, nil
		}, jwt.WithValidMethods([]string{"PS256"}), jwt.WithAudience(base+"/oauth2/v2.0/token"), jwt.WithIssuer(ClientID),
			jwt.WithSubject(ClientID), jwt.WithExpirationRequired())
		if err != nil {
			return no("AADSTS700027")
		}
		for _, service := range []string{"https://management.azure.com", "https://vault.azure.net"} {
			if slices.Contains(strings.Fields(form.Get("scope")), service+"/.default") {
				return 200, obj{"token_type": "Bearer", "expires_in": 3599, "access_token": token(service)}
			}
		}
		return no("AADSTS500011")
	}
	return no("AADSTS90002")
}

// page cuts a list as Azure does. Vaults put the port in the next address.
func (s *Sim) page(r *http.Request, host string, all []obj) (int, any) {
	if s.Broken {
		return 200, obj{}
	}
	size := s.PageSize
	if size == 0 {
		size = 25
	}
	q := r.URL.Query()
	if n, _ := strconv.Atoi(q.Get("maxresults")); n > 0 {
		size = n
	}
	skip, _ := strconv.Atoi(q.Get("$skiptoken"))
	rest := all[min(skip, len(all)):]
	out := obj{"value": rest, "nextLink": nil}
	if len(rest) > size {
		q.Set("$skiptoken", strconv.Itoa(skip+size))
		out = obj{"value": rest[:size], "nextLink": "https://" + host + r.URL.Path + "?" + q.Encode()}
		if s.Next != "" {
			out["nextLink"] = s.Next
		}
	}
	return 200, out
}

func (v *Vault) id() string {
	return "/subscriptions/" + Subscription + "/resourceGroups/" + v.Group + "/providers/Microsoft.KeyVault/vaults/" + v.Name
}

func (s *Sim) arm(r *http.Request) (int, any) {
	if r.Header.Get("Authorization") != "Bearer "+token("https://management.azure.com") {
		return refuse(401, "InvalidAuthenticationToken", "")
	}
	version := r.URL.Query().Get("api-version")
	const provider = "/providers/Microsoft.KeyVault/vaults"
	if r.URL.Path == "/subscriptions/"+Subscription+provider {
		if version != "2026-02-01" {
			return refuse(400, "InvalidApiVersionParameter", "")
		}
		all := []obj{}
		for _, v := range s.Vaults {
			if len(s.Actions) == 0 {
				break
			}
			public := "Enabled"
			if v.Private {
				public = "Disabled"
			}
			p := obj{"tenantId": TenantID, "vaultUri": "https://" + strings.ToLower(v.Name) + ".vault.azure.net/", "publicNetworkAccess": public,
				"enableRbacAuthorization": true, "accessPolicies": []obj{}}
			if v.UsesPolicies {
				p["enableRbacAuthorization"] = nil // as for vaults made with an old version
				policies := []obj{{"objectId": "7a000000-0000-4000-8000-00000000000f", "permissions": obj{"secrets": []string{"get", "set"}}}}
				if v.Policies != nil {
					policies = append(policies, obj{"objectId": strings.ToUpper(ObjectID), "permissions": obj{"keys": v.Policies, "secrets": v.Policies, "certificates": v.Policies}})
				}
				p["accessPolicies"] = policies
			}
			all = append(all, obj{"id": v.id(), "name": v.Name, "location": "westeurope", "tags": obj{"note": Canary}, "properties": p})
		}
		return s.page(r, "management.azure.com", all)
	}
	for _, v := range s.Vaults {
		rest, ok := strings.CutPrefix(strings.ToLower(r.URL.Path), strings.ToLower(v.id()))
		if !ok || v.Hidden {
			continue
		}
		switch {
		case rest == "" && version == "2026-02-01":
			return 200, obj{"id": v.id()}
		case rest == "/providers/microsoft.authorization/permissions" && version == "2022-04-01":
			return s.page(r, "management.azure.com", []obj{{"actions": s.Actions, "notActions": []string{}, "dataActions": s.DataActions, "notDataActions": []string{}}})
		}
	}
	return refuse(404, "ResourceNotFound", "")
}

func (s *Sim) vault(r *http.Request, v *Vault) (int, any) {
	if r.Header.Get("Authorization") != "Bearer "+token("https://vault.azure.net") {
		return refuse(401, "Unauthorized", "")
	}
	if v.Private {
		return refuse(403, "Forbidden", "ForbiddenByConnection")
	}
	if v.Refuses != "" {
		return refuse(403, "Forbidden", v.Refuses)
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 1 {
		// The value of a secret. Nothing may ever ask for it.
		return 200, obj{"value": Canary + "-secret-value"}
	}
	c := parts[0]
	if v.UsesPolicies && !slices.Contains(v.Policies, "list") {
		return refuse(403, "Forbidden", "ForbiddenByPolicy")
	}
	needed := "Microsoft.KeyVault/vaults/*/read"
	if c == "secrets" {
		needed = "Microsoft.KeyVault/vaults/secrets/readMetadata/action"
	}
	if !v.UsesPolicies && !slices.Contains(s.DataActions, needed) {
		return refuse(403, "Forbidden", "ForbiddenByRbac")
	}
	if c == "certificates" && v.NoCertificates {
		return refuse(403, "Forbidden", "ForbiddenByRbac")
	}
	host := r.URL.Host
	all := []obj{}
	for _, i := range v.Items[c] {
		a := obj{"enabled": !i.Disabled, "created": 1700000000, "updated": 1700000000, "recoveryLevel": "Recoverable+Purgeable"}
		if !i.From.IsZero() {
			a["nbf"] = i.From.Unix()
		}
		if !i.Till.IsZero() {
			a["exp"] = i.Till.Unix()
		}
		o := obj{"attributes": a, "tags": obj{"note": Canary}}
		id := "https://" + host + "/" + c + "/" + i.Name
		switch c {
		case "keys":
			o["kid"], o["managed"] = id, i.Managed
		case "secrets":
			o["id"], o["managed"], o["contentType"] = id, i.Managed, Canary
		default:
			o["id"], o["x5t"] = id, "fLi3U52HunIVNXubkEnf8tP6Wbo"
		}
		all = append(all, o)
	}
	return s.page(r, host+":443", all)
}
