package okta

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/selfcert"
)

const (
	maxResponse = 16 << 20
	// maxPages bounds one listing, so that an endless chain of next-page links ends.
	maxPages = 10_000
	// renewBefore is how long before its end a token is replaced.
	renewBefore = 5 * time.Minute
)

// apiError carries what is safe to keep from a refused request. Okta's message
// is left out, because it can repeat request details.
type apiError struct {
	Status int
	Code   string
}

func (e *apiError) Error() string { return fmt.Sprintf("Okta returned %d %s", e.Status, e.Code) }

var (
	errAddress = errors.New("the address is not in this Okta org")
	errPages   = errors.New("Okta sent more pages than expected")
	errAnswer  = errors.New("Okta sent an answer that could not be read")
	// errEmpty is how Okta answers an application that has a scope but no
	// administrator role: with success, and nothing in it.
	errEmpty = errors.New("Okta sent an empty answer")
)

// errorCode is the form of Okta's own codes and of OAuth's.
var errorCode = regexp.MustCompile(`^(E\d{7}|[a-z_]{1,60})$`)

// session is one sign-in, for one scope. It only reads: apart from asking for a
// token, it has no method that sends anything but GET.
//
// Every request is signed with a key that exists only in this session (DPoP,
// RFC 9449), so a token that leaks is useless without it. Okta requires this of
// new API services applications by default.
type session struct {
	http   *http.Client
	host   string
	client string
	id     *connector.Identity
	scope  string
	proof  *ecdsa.PrivateKey
	// wait is replaced in tests.
	wait func(context.Context, time.Duration) error

	token, scheme string
	until         time.Time
	reserve       time.Duration // how long before until to get a new token
	tokenNonce    string        // for the token address
	nonce         string        // for everything else
	// patient requests belong to a scan. They wait longer for Okta, and repeat a
	// request that failed on the way.
	patient bool
}

func (c *Connector) signIn(ctx context.Context, client *http.Client, t connector.Target, scope string) (*session, error) {
	if t.Identity == nil {
		return nil, errors.New("no key")
	}
	// The address decides where the signed statement goes, so it is checked
	// again here and not only when it is entered.
	if !validHost(t.Config["domain"]) || !clientID.MatchString(t.Config["client_id"]) {
		return nil, errAddress
	}
	s := &session{http: client, host: t.Config["domain"], client: t.Config["client_id"], id: t.Identity, wait: c.wait}
	return s.as(ctx, scope)
}

// as signs in again for another scope, with a new key for proofs.
func (s *session) as(ctx context.Context, scope string) (*session, error) {
	proof, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	other := &session{http: s.http, host: s.host, client: s.client, id: s.id, wait: s.wait, scope: scope, proof: proof, tokenNonce: s.tokenNonce}
	if err := other.renew(ctx); err != nil {
		return nil, err
	}
	return other, nil
}

func random() string {
	b := make([]byte, 18)
	_, _ = rand.Read(b) // never fails
	return base64.RawURLEncoding.EncodeToString(b)
}

// assertion proves who is asking, in place of a password.
func (s *session) assertion(address string) (string, error) {
	key, err := selfcert.PublicJWK(s.id.Certificate)
	if err != nil {
		return "", err
	}
	now := time.Now()
	t := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"iss": s.client, "sub": s.client, "aud": address,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "jti": random()})
	t.Header["kid"] = key.KeyID
	return t.SignedString(s.id.Key)
}

// proofFor proves that the sender of a request holds this session's key.
func (s *session) proofFor(method string, u *url.URL, nonce, token string) (string, error) {
	public, err := s.proof.PublicKey.Bytes() // 4, then x and y of 32 bytes each
	if err != nil {
		return "", err
	}
	claims := jwt.MapClaims{"htm": method, "htu": "https://" + u.Host + u.EscapedPath(), "iat": time.Now().Unix(), "jti": random()}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	if token != "" {
		sum := sha256.Sum256([]byte(token))
		claims["ath"] = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	t := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	t.Header["typ"] = "dpop+jwt"
	t.Header["jwk"] = map[string]string{"kty": "EC", "crv": "P-256",
		"x": base64.RawURLEncoding.EncodeToString(public[1:33]), "y": base64.RawURLEncoding.EncodeToString(public[33:])}
	return t.SignedString(s.proof)
}

// renew gets a token.
func (s *session) renew(ctx context.Context) error {
	u := &url.URL{Scheme: "https", Host: s.host, Path: "/oauth2/v1/token"}
	var answer struct {
		Token   string `json:"access_token"`
		Type    string `json:"token_type"`
		Expires int    `json:"expires_in"`
		Scope   string `json:"scope"`
	}
	_, err := s.send(ctx, &s.tokenNonce, func() (*http.Request, error) {
		statement, err := s.assertion(u.String())
		if err != nil {
			return nil, err
		}
		proof, err := s.proofFor(http.MethodPost, u, s.tokenNonce, "")
		if err != nil {
			return nil, err
		}
		form := url.Values{"grant_type": {"client_credentials"}, "scope": {s.scope},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {statement}}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(form.Encode()))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("DPoP", proof)
		return req, nil
	}, &answer)
	if err != nil {
		return err
	}
	switch strings.ToLower(answer.Type) {
	case "dpop":
		s.scheme = "DPoP"
	case "bearer": // the application does not ask for proofs
		s.scheme = "Bearer"
	default:
		return errAnswer
	}
	// A token for anything other than what was asked for is not used.
	if answer.Token == "" || answer.Scope != s.scope {
		return errAnswer
	}
	life := time.Duration(min(max(answer.Expires, 60), 86400)) * time.Second
	s.token, s.until, s.reserve = answer.Token, time.Now().Add(life), min(renewBefore, life/2)
	return nil
}

// get reads an address in this org into out, which must list only the fields it
// wants. It returns the address of the next page, if there is one.
func (s *session) get(ctx context.Context, address string, out any) (next string, err error) {
	u, err := url.Parse(address)
	// Also covers next-page links, which come from the answer.
	if err != nil || u.Scheme != "https" || u.Host != s.host || u.User != nil || u.Fragment != "" {
		return "", errAddress
	}
	if time.Until(s.until) < s.reserve {
		if err := s.renew(ctx); err != nil {
			return "", err
		}
	}
	header, err := s.send(ctx, &s.nonce, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", s.scheme+" "+s.token)
		if s.scheme == "DPoP" {
			proof, err := s.proofFor(http.MethodGet, u, s.nonce, s.token)
			if err != nil {
				return nil, err
			}
			req.Header.Set("DPoP", proof)
		}
		return req, nil
	}, out)
	return nextLink(header), err
}

// send makes a request, and makes it again where that can help. make is called
// for each attempt, because a proof works only once.
func (s *session) send(ctx context.Context, nonce *string, make func() (*http.Request, error), out any) (http.Header, error) {
	tries, longest := 3, 30*time.Second
	if s.patient {
		tries, longest = 6, 5*time.Minute
	}
	renonced := false
	for attempt := 0; ; attempt++ {
		req, err := make()
		if err != nil {
			return nil, err
		}
		header, pause, err := s.once(req, out)
		if err == nil {
			return header, nil
		}
		var ae *apiError
		if fresh := header.Get("DPoP-Nonce"); errors.As(err, &ae) && ae.Code == "use_dpop_nonce" && fresh != "" && !renonced {
			// Not a failure: Okta names the value that the next proof must contain.
			renonced, *nonce = true, fresh
			attempt--
			continue
		}
		if pause < 0 || attempt == tries {
			return nil, err
		}
		if pause == 0 {
			pause = time.Second << attempt
		}
		if pause > longest {
			return nil, err
		}
		if err := s.wait(ctx, pause); err != nil {
			return nil, err
		}
	}
}

// once returns a negative pause when trying again would not help, and zero when
// Okta did not say how long to wait.
func (s *session) once(req *http.Request, out any) (http.Header, time.Duration, error) {
	passing := time.Duration(-1) // for trouble that may pass: a scan tries again
	if s.patient {
		passing = 0
	}
	ctx := req.Context()
	resp, err := s.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, -1, ctx.Err()
		}
		return nil, passing, errors.New("Okta could not be reached")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		if ctx.Err() != nil {
			return nil, -1, ctx.Err()
		}
		return nil, passing, errors.New("Okta stopped in the middle of an answer")
	}
	if resp.StatusCode == http.StatusOK {
		if len(bytes.TrimSpace(body)) == 0 {
			return resp.Header, -1, errEmpty
		}
		if json.Unmarshal(body, out) != nil {
			return resp.Header, -1, errAnswer
		}
		return resp.Header, 0, nil
	}
	var e struct {
		OAuth string `json:"error"`
		Code  string `json:"errorCode"`
	}
	_ = json.Unmarshal(body, &e)
	ae := &apiError{resp.StatusCode, "unknown"}
	for _, code := range []string{e.OAuth, e.Code} {
		if errorCode.MatchString(code) {
			ae.Code = code
		}
	}
	// An API address names the reason in a header and not in the body.
	if strings.Contains(resp.Header.Get("WWW-Authenticate"), `error="use_dpop_nonce"`) {
		ae.Code = "use_dpop_nonce"
	}
	switch resp.StatusCode {
	case http.StatusTooManyRequests:
		return resp.Header, untilReset(resp.Header), ae
	case http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return resp.Header, passing, ae
	}
	return resp.Header, -1, ae
}

// untilReset reads when Okta accepts requests again. It is a time by Okta's
// clock, so it is compared with that clock and not with this machine's.
func untilReset(h http.Header) time.Duration {
	reset, err := strconv.ParseInt(h.Get("X-Rate-Limit-Reset"), 10, 64)
	if err != nil || reset <= 0 {
		return 0
	}
	now, err := http.ParseTime(h.Get("Date"))
	if err != nil {
		now = time.Now()
	}
	seconds := min(max(reset-now.Unix(), 0), 86400)
	return time.Duration(seconds+1) * time.Second
}

// linkForm matches one link and its parameters. An address may contain commas.
var linkForm = regexp.MustCompile(`<([^>]*)>([^<]*)`)

// nextLink finds the next page in the Link headers.
func nextLink(h http.Header) string {
	for _, line := range h.Values("Link") {
		for _, link := range linkForm.FindAllStringSubmatch(line, -1) {
			if strings.Contains(link[2], `rel="next"`) {
				return link[1]
			}
		}
	}
	return ""
}

// list reads every page of a collection. With an error, it returns what it had
// read.
func list[T any](ctx context.Context, s *session, address string) (all []T, err error) {
	for n := 0; address != ""; n++ {
		if n == maxPages {
			return all, errPages
		}
		var page []T
		next, err := s.get(ctx, address, &page)
		if err != nil {
			return all, err
		}
		all = append(all, page...)
		if next == address {
			return all, errPages
		}
		address = next
	}
	return all, nil
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}
