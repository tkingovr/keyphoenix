// Package oktasim imitates the parts of one Okta org that the Okta connector
// uses, for tests. It follows Okta's published documentation and has not been
// compared with a real org: a passing test shows that Keyphoenix behaves as
// designed, not that Okta does.
package oktasim

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/tkingovr/keyphoenix/internal/selfcert"
)

// Values that must never leave the connector. Tests search for them.
const (
	SecretValue = "CANARY-client-secret"
	SecretHash  = "CANARY-secret-hash"
	PrivateNote = "CANARY-provider-message"
	AccessToken = "CANARY-access-token"
)

// The org and Keyphoenix's application in it.
const (
	Domain   = "example.okta.com"
	ClientID = "0oaKEYPHOENIX0000001"
)

// Applications in the example org.
const (
	Payroll  = "0oaPAYROLL0000000001" // SAML, about to renew its certificate
	Travel   = "0oaTRAVEL00000000001" // SAML, shares Wiki's certificate
	Wiki     = "0oaWIKI0000000000001" // WS-Federation, deactivated
	Portal   = "0oaPORTAL00000000001" // signs in with client secrets
	Reports  = "0oaREPORTS0000000001" // signs in with public keys
	Phone    = "0oaPHONE000000000001" // a public client, which holds neither
	Bookmark = "0oaBOOKMARK000000001"
)

// Object is a record in the form Okta sends it.
type Object = map[string]any

// Org is what an org contains.
type Org struct {
	Apps    []Object
	Keys    map[string][]Object // by application, as are the rest
	Secrets map[string][]Object
	JWKS    map[string][]Object
	Groups  map[string][]Object
}

// Sim is one imitation org. It is an http.RoundTripper.
type Sim struct {
	Key    *selfcert.JWK // the public key an administrator added
	Scopes []string      // granted to Keyphoenix
	Role   string        // administrator role; none if empty
	// NoProofs is an application that does not require DPoP.
	NoProofs bool
	// NonceForCalls makes the API ask for a nonce too, as RFC 9449 allows.
	NonceForCalls bool
	// NoClientCredentials is a role without "View client credentials".
	NoClientCredentials bool
	PageSize            int // 0 means as many as were asked for
	WrappedJWKS         bool
	TokenLife           int // seconds; 0 means an hour
	Org                 *Org

	// Fail, if set, decides the status of an API call by its path. 0 lets the
	// call through, and -1 breaks the connection.
	Fail func(path string) int
	// NextLink, if set, replaces every next-page link.
	NextLink string

	mu       sync.Mutex
	calls    []string
	throttle int
	used     map[string]bool // jti values
	tokens   map[string]token
}

type token struct {
	scope, thumbprint string
	until             time.Time
}

// Client returns an HTTP client that reaches only the simulator.
func (s *Sim) Client() *http.Client { return &http.Client{Transport: s} }

// Throttle makes the next n API calls fail with 429.
func (s *Sim) Throttle(n int) { s.mu.Lock(); s.throttle = n; s.mu.Unlock() }

// Calls lists every request as "METHOD host/path".
func (s *Sim) Calls() []string { s.mu.Lock(); defer s.mu.Unlock(); return slices.Clone(s.calls) }

const nonce = "sim-nonce"

type answer struct {
	status int
	body   any
	header http.Header
}

func refuse(status int, code string) answer {
	return answer{status, Object{"errorCode": code, "errorSummary": PrivateNote, "errorCauses": []any{}}, nil}
}

func refuseToken(code string) answer {
	return answer{400, Object{"error": code, "error_description": PrivateNote}, nil}
}

// RoundTrip implements http.RoundTripper.
func (s *Sim) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, r.Method+" "+r.URL.Host+r.URL.Path)
	if r.URL.Host != Domain {
		return nil, fmt.Errorf("simulator: unexpected host %s", r.URL.Host)
	}
	if s.Org == nil {
		s.Org = Example()
	}
	if s.used == nil {
		s.used, s.tokens = map[string]bool{}, map[string]token{}
	}
	var a answer
	if r.URL.Path == "/oauth2/v1/token" {
		a = s.token(r)
	} else {
		if s.Fail != nil {
			switch status := s.Fail(r.URL.Path); {
			case status < 0:
				return nil, errors.New("simulator: connection broken")
			case status > 0:
				a = refuse(status, "E0000009")
			}
		}
		if a.status == 0 {
			a = s.api(r)
		}
	}
	var b []byte
	if a.body != nil {
		var err error
		if b, err = json.Marshal(a.body); err != nil {
			return nil, err
		}
	}
	h := http.Header{"Content-Type": {"application/json"}, "Date": {time.Now().UTC().Format(http.TimeFormat)}}
	for k, v := range a.header {
		h[k] = v
	}
	return &http.Response{StatusCode: a.status, Status: http.StatusText(a.status), Header: h, Request: r,
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Body: io.NopCloser(bytes.NewReader(b)), ContentLength: int64(len(b))}, nil
}

func (s *Sim) token(r *http.Request) answer {
	b, _ := io.ReadAll(r.Body)
	form, _ := url.ParseQuery(string(b))
	if r.Method != "POST" || form.Get("grant_type") != "client_credentials" || form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		return refuseToken("invalid_request")
	}
	if !s.validAssertion(form.Get("client_assertion")) {
		a := refuseToken("invalid_client")
		a.status = 401
		return a
	}
	thumbprint, code := s.validProof(r, "", true)
	if thumbprint == "" && (!s.NoProofs || r.Header.Get("DPoP") != "") {
		a := refuseToken(code)
		a.header = http.Header{"Dpop-Nonce": {nonce}}
		return a
	}
	scope := form.Get("scope")
	if !slices.Contains(s.Scopes, scope) {
		return refuseToken("invalid_scope")
	}
	life := s.TokenLife
	if life == 0 {
		life = 3600
	}
	value := fmt.Sprintf("%s-%d", AccessToken, len(s.tokens))
	kind := "DPoP"
	if s.NoProofs {
		kind, thumbprint = "Bearer", ""
	}
	s.tokens[value] = token{scope, thumbprint, time.Now().Add(time.Duration(life) * time.Second)}
	return answer{200, Object{"token_type": kind, "expires_in": life, "access_token": value, "scope": scope}, nil}
}

// once reports whether an ID is new: a signed statement works only one time.
func (s *Sim) once(jti any) bool {
	id, _ := jti.(string)
	fresh := id != "" && !s.used[id]
	s.used[id] = true
	return fresh
}

func (s *Sim) validAssertion(text string) bool {
	if s.Key == nil {
		return false
	}
	claims := jwt.MapClaims{}
	t, err := jwt.ParseWithClaims(text, claims, func(t *jwt.Token) (any, error) {
		if t.Header["kid"] != s.Key.KeyID {
			return nil, errors.New("unknown key")
		}
		return rsaKey(s.Key)
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithAudience("https://"+Domain+"/oauth2/v1/token"), jwt.WithIssuer(ClientID), jwt.WithSubject(ClientID), jwt.WithExpirationRequired())
	if err != nil || !t.Valid {
		return false
	}
	exp, _ := claims.GetExpirationTime()
	return time.Until(exp.Time) <= time.Hour && s.once(claims["jti"])
}

// validProof checks a DPoP proof. It returns the thumbprint of the key that
// signed it, or the reason for refusing it.
func (s *Sim) validProof(r *http.Request, accessToken string, needNonce bool) (thumbprint, code string) {
	claims := jwt.MapClaims{}
	t, err := jwt.ParseWithClaims(r.Header.Get("DPoP"), claims, func(t *jwt.Token) (any, error) {
		k, _ := t.Header["jwk"].(map[string]any)
		if t.Header["typ"] != "dpop+jwt" || k["kty"] != "EC" || k["crv"] != "P-256" || k["d"] != nil {
			return nil, errors.New("not a proof")
		}
		x, _ := k["x"].(string)
		y, _ := k["y"].(string)
		sum := sha256.Sum256(fmt.Appendf(nil, `{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`, x, y))
		thumbprint = base64.RawURLEncoding.EncodeToString(sum[:])
		rawX, _ := base64.RawURLEncoding.DecodeString(x)
		rawY, _ := base64.RawURLEncoding.DecodeString(y)
		return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), slices.Concat([]byte{4}, rawX, rawY))
	}, jwt.WithValidMethods([]string{"ES256"}))
	if err != nil || !t.Valid || claims["htm"] != r.Method || claims["htu"] != "https://"+r.URL.Host+r.URL.Path || !s.once(claims["jti"]) {
		return "", "invalid_dpop_proof"
	}
	if accessToken != "" {
		sum := sha256.Sum256([]byte(accessToken))
		if claims["ath"] != base64.RawURLEncoding.EncodeToString(sum[:]) {
			return "", "invalid_dpop_proof"
		}
	}
	if needNonce && claims["nonce"] != nonce {
		return "", "use_dpop_nonce"
	}
	return thumbprint, ""
}

func (s *Sim) api(r *http.Request) answer {
	if r.Method != "GET" {
		return refuse(405, "E0000022")
	}
	scheme, value, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	t, ok := s.tokens[value]
	if !ok || time.Now().After(t.until) || (scheme == "DPoP") != (t.thumbprint != "") {
		return refuse(401, "E0000011")
	}
	if t.thumbprint != "" {
		by, code := s.validProof(r, value, s.NonceForCalls)
		if by != t.thumbprint {
			return answer{401, nil, http.Header{"Www-Authenticate": {`DPoP error="` + code + `", error_description="` + PrivateNote + `"`}, "Dpop-Nonce": {nonce}}}
		}
	}
	if s.throttle > 0 {
		s.throttle--
		a := refuse(429, "E0000047")
		a.header = http.Header{"X-Rate-Limit-Reset": {strconv.FormatInt(time.Now().Unix()+2, 10)}}
		return a
	}
	if s.Role == "" {
		return answer{200, nil, nil}
	}
	if r.URL.Path == "/oauth2/v1/clients/"+ClientID+"/roles" {
		if t.scope != "okta.roles.read" {
			return refuse(403, "E0000006")
		}
		return answer{200, []Object{{"id": "ra1", "type": s.Role, "label": s.Role, "status": "ACTIVE", "assignmentType": "CLIENT"}}, nil}
	}
	if t.scope != "okta.apps.read" {
		return refuse(403, "E0000006")
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/"), "/")
	if parts[0] != "apps" {
		return refuse(404, "E0000022")
	}
	if len(parts) == 1 {
		var apps []Object
		for _, a := range s.Org.Apps {
			if a["status"] == "ACTIVE" || r.URL.Query().Get("includeNonDeleted") == "true" {
				apps = append(apps, a)
			}
		}
		return s.page(r, apps)
	}
	i := slices.IndexFunc(s.Org.Apps, func(a Object) bool { return a["id"] == parts[1] })
	if i < 0 {
		return refuse(404, "E0000007")
	}
	switch path := strings.Join(parts[2:], "/"); path {
	case "":
		return answer{200, s.Org.Apps[i], nil}
	case "credentials/keys":
		return s.page(r, s.Org.Keys[parts[1]])
	case "credentials/secrets", "credentials/jwks":
		if s.NoClientCredentials {
			return refuse(403, "E0000006")
		}
		if path == "credentials/secrets" {
			return s.page(r, s.Org.Secrets[parts[1]])
		}
		if s.WrappedJWKS {
			return answer{200, Object{"jwks": Object{"keys": append([]Object{}, s.Org.JWKS[parts[1]]...)}}, nil}
		}
		return answer{200, append([]Object{}, s.Org.JWKS[parts[1]]...), nil}
	case "groups":
		groups := s.Org.Groups[parts[1]]
		if r.URL.Query().Get("expand") != "group" {
			groups = slices.Clone(groups)
			for i, g := range groups {
				groups[i] = Object{"id": g["id"]}
			}
		}
		return s.page(r, groups)
	}
	return refuse(404, "E0000022")
}

func (s *Sim) page(r *http.Request, all []Object) answer {
	q := r.URL.Query()
	from, _ := strconv.Atoi(q.Get("after"))
	size, err := strconv.Atoi(q.Get("limit"))
	if err != nil {
		size = max(len(all), 1)
	}
	if s.PageSize > 0 {
		size = min(size, s.PageSize)
	}
	from = min(from, len(all))
	to := min(from+size, len(all))
	a := answer{200, append([]Object{}, all[from:to]...), http.Header{"Link": {fmt.Sprintf(`<https://%s%s>; rel="self"`, Domain, r.URL.RequestURI())}}}
	if to < len(all) {
		q.Set("after", strconv.Itoa(to))
		next := "https://" + Domain + r.URL.Path + "?" + q.Encode()
		if s.NextLink != "" {
			next = s.NextLink
		}
		a.header.Add("Link", "<"+next+`>; rel="next"`)
	}
	return a
}

func rsaKey(k *selfcert.JWK) (any, error) {
	n, err := base64.RawURLEncoding.DecodeString(k.Modulus)
	if err != nil {
		return nil, err
	}
	e, err := base64.RawURLEncoding.DecodeString(k.Exponent)
	if err != nil {
		return nil, err
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
}

// Certificate makes a public certificate that ends at a given time, and returns
// it as Okta sends it.
func Certificate(name string, from, until time.Time) string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: from, NotAfter: until}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// Example returns an org with one application of each kind that matters here.
func Example() *Org {
	today := time.Now().UTC().Truncate(24 * time.Hour)
	day := func(n int) time.Time { return today.AddDate(0, 0, n) }
	key := func(kid string, from, until int) Object {
		return Object{"kid": kid, "kty": "RSA", "use": "sig", "e": "AQAB", "n": "not-read", "created": stamp(day(from)), "lastUpdated": stamp(day(from)),
			"expiresAt": stamp(day(until)), "x5c": []string{Certificate(kid, day(from), day(until))}, "x5t#S256": "not-read"}
	}
	saml := func(id, label, mode, status, kid string) Object {
		return Object{"id": id, "name": "example_" + label, "label": label, "status": status, "signOnMode": mode, "created": stamp(day(-900)),
			"credentials": Object{"signing": Object{"kid": kid}, "userNameTemplate": Object{"template": "${source.login}"}}, "settings": Object{"notes": Object{"admin": PrivateNote}}}
	}
	oidc := func(id, label, kind, method string, more Object) Object {
		client := Object{"application_type": kind}
		for k, v := range more {
			client[k] = v
		}
		return Object{"id": id, "name": "oidc_client", "label": label, "status": "ACTIVE", "signOnMode": "OPENID_CONNECT", "created": stamp(day(-400)),
			"credentials": Object{"signing": Object{"kid": "okta-signs-tokens-with-this"},
				"oauthClient": Object{"client_id": id, "client_secret": SecretValue, "token_endpoint_auth_method": method, "autoKeyRotation": true}},
			"settings": Object{"oauthClient": client}}
	}
	secret := func(id, status string, from int) Object {
		return Object{"id": id, "status": status, "client_secret": SecretValue, "secret_hash": SecretHash, "created": stamp(day(from)), "lastUpdated": stamp(day(from))}
	}
	group := func(id, name string) Object {
		return Object{"id": id, "priority": 0, "profile": Object{}, "_embedded": Object{"group": Object{"id": id, "profile": Object{"name": name, "description": PrivateNote}}}}
	}
	return &Org{
		Apps: []Object{
			oidc(ClientID, "Keyphoenix", "service", "private_key_jwt", nil),
			saml(Payroll, "Payroll", "SAML_2_0", "ACTIVE", "payroll-current-key"),
			saml(Travel, "Travel", "SAML_2_0", "ACTIVE", "shared-signing-key"),
			saml(Wiki, "Old wiki", "WS_FEDERATION", "INACTIVE", "shared-signing-key"),
			oidc(Portal, "Customer portal", "web", "client_secret_basic", nil),
			oidc(Reports, "Nightly reports", "service", "private_key_jwt", Object{"jwks_uri": ""}),
			oidc(Phone, "Phone app", "native", "none", nil),
			{"id": Bookmark, "name": "bookmark", "label": "Lunch menu", "status": "ACTIVE", "signOnMode": "BOOKMARK", "credentials": Object{}, "settings": Object{}},
		},
		Keys: map[string][]Object{
			Payroll: {key("payroll-current-key", -3640, 20), key("payroll-next-key", -2, 3650)},
			Travel:  {key("shared-signing-key", -300, 400)},
			Wiki:    {key("shared-signing-key", -300, 400)},
		},
		Secrets: map[string][]Object{Portal: {secret("ocsPORTALold00000001", "INACTIVE", -400), secret("ocsPORTALnew00000001", "ACTIVE", -30)}},
		JWKS: map[string][]Object{
			ClientID: {{"id": "pksKEYPHOENIX0000001", "kid": "keyphoenix", "status": "ACTIVE", "kty": "RSA", "created": stamp(day(-1))}},
			Reports:  {{"id": "pksREPORTS0000000001", "kid": "reports-2025", "status": "ACTIVE", "kty": "RSA", "created": stamp(day(-200))}},
		},
		Groups: map[string][]Object{
			Payroll: {group("00gEVERYONE000000001", "Everyone"), group("00gFINANCE0000000001", "Finance")},
			Portal:  {group("00gEVERYONE000000001", "Everyone")},
		},
	}
}
