package keyvault

import (
	"bytes"
	"context"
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

	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/connector/microsoft"
)

const (
	// armHost is Azure Resource Manager, which knows the vaults.
	armHost = "management.azure.com"
	// vaultSuffix ends the address of every vault in Azure's worldwide cloud.
	vaultSuffix = ".vault.azure.net"

	maxResponse = 16 << 20
	// maxPages bounds one listing, so that an endless chain of next-page links ends.
	maxPages = 10_000
	// maxItems bounds what one listing may take in memory.
	maxItems = 250_000
	// renewBefore is how long before its end a token is replaced.
	renewBefore = 5 * time.Minute
)

// apiError carries what is safe to keep from a refused request. Azure's message
// is left out, because it repeats identifiers and addresses.
type apiError struct {
	Status      int
	Code, Inner string
}

func (e *apiError) Error() string { return fmt.Sprintf("Azure returned %d %s", e.Status, e.code()) }

// code is the more exact of the two codes that a vault sends.
func (e *apiError) code() string {
	if e.Inner != "" {
		return e.Inner
	}
	return e.Code
}

var (
	errAddress     = errors.New("Azure named an address that Keyphoenix does not trust")
	errPages       = errors.New("Azure sent more pages than expected")
	errAnswer      = errors.New("Azure sent an answer that could not be read")
	errUnreachable = errors.New("Azure could not be reached")
)

var errorCode = regexp.MustCompile(`^[A-Za-z0-9_]{1,80}$`)

type token struct {
	value string
	until time.Time
}

// session is one sign-in. It only reads: apart from asking for a token, it has
// no method that sends anything but GET.
type session struct {
	login  *microsoft.Login
	client func(hosts ...string) *http.Client
	tokens map[string]token // by service
	// patient requests belong to a scan. They wait longer for Azure, and repeat
	// a request that failed on the way.
	patient bool
	// wait is replaced in tests.
	wait func(context.Context, time.Duration) error
}

func (c *Connector) signIn(ctx context.Context, t connector.Target) (*session, error) {
	login, err := microsoft.NewLogin(c.client(microsoft.LoginHost), t)
	if err != nil {
		return nil, err
	}
	s := &session{login: login, client: c.client, tokens: map[string]token{}, wait: c.wait}
	_, err = s.token(ctx, armHost)
	return s, err
}

// token returns a token for a host. The one for vaults is accepted by every
// vault that lets Keyphoenix in, so it is sent only to addresses under Azure's
// own domain.
func (s *session) token(ctx context.Context, host string) (string, error) {
	service := "https://" + armHost
	if host != armHost {
		service = "https://vault.azure.net"
	}
	if t := s.tokens[service]; time.Until(t.until) > renewBefore {
		return t.value, nil
	}
	value, until, err := s.login.Token(ctx, service)
	if err != nil {
		return "", err
	}
	s.tokens[service] = token{value, until}
	return value, nil
}

// self returns Keyphoenix's own object ID, as Azure states it in the token. It
// is empty if the token cannot be read. It is only compared with the IDs in a
// vault's access policies, so the signature does not matter.
func (s *session) self(ctx context.Context) (string, error) {
	t, err := s.token(ctx, armHost)
	if err != nil {
		return "", err
	}
	var claims struct {
		ObjectID string `json:"oid"`
	}
	if parts := strings.Split(t, "."); len(parts) == 3 {
		if b, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
			_ = json.Unmarshal(b, &claims)
		}
	}
	return claims.ObjectID, nil
}

// site is one host that a session reads from.
type site struct {
	*session
	host string
	http *http.Client
}

func (s *session) at(host string) *site { return &site{s, host, s.client(host)} }

// get reads an address on this site into out, which must list only the fields
// it wants.
func (s *site) get(ctx context.Context, address string, out any) error {
	u, err := url.Parse(address)
	if err != nil {
		return errAddress
	}
	// Vaults name the port in their next-page links.
	if u.Port() == "443" {
		u.Host = u.Hostname()
	}
	// Also covers next-page links, which come from the answer.
	if u.Scheme != "https" || u.Host != s.host || u.User != nil || u.Fragment != "" {
		return errAddress
	}
	tries, longest := 3, 30*time.Second
	if s.patient {
		tries, longest = 6, 5*time.Minute
	}
	for attempt := 0; ; attempt++ {
		pause, err := s.once(ctx, u, out)
		// A vault that cannot be reached at all is rarely back within a minute.
		if err == nil || pause < 0 || attempt == tries || attempt == 2 && errors.Is(err, errUnreachable) {
			return err
		}
		if pause == 0 {
			pause = time.Second << attempt
		}
		if pause > longest {
			return err
		}
		if err := s.wait(ctx, pause); err != nil {
			return err
		}
	}
}

// once returns a negative pause when trying again would not help, and zero when
// Azure did not say how long to wait.
func (s *site) once(ctx context.Context, u *url.URL, out any) (time.Duration, error) {
	passing := time.Duration(-1) // for trouble that may pass: a scan tries again
	if s.patient {
		passing = 0
	}
	bearer, err := s.token(ctx, s.host)
	if err != nil {
		return -1, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return -1, errAddress
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/json")
	resp, err := s.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return -1, ctx.Err()
		}
		return passing, errUnreachable
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		if ctx.Err() != nil {
			return -1, ctx.Err()
		}
		return passing, errors.New("Azure stopped in the middle of an answer")
	}
	if resp.StatusCode == http.StatusOK {
		if json.Unmarshal(body, out) != nil {
			return -1, errAnswer
		}
		return 0, nil
	}
	var e struct {
		Error struct {
			Code  string `json:"code"`
			Inner struct {
				Code string `json:"code"`
			} `json:"innererror"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &e)
	ae := &apiError{Status: resp.StatusCode, Code: "unknown"}
	if errorCode.MatchString(e.Error.Code) {
		ae.Code = e.Error.Code
	}
	if errorCode.MatchString(e.Error.Inner.Code) {
		ae.Inner = e.Error.Inner.Code
	}
	switch resp.StatusCode {
	case http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		seconds, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		return time.Duration(min(max(seconds, 0), 86400)) * time.Second, ae
	case http.StatusInternalServerError, http.StatusBadGateway:
		return passing, ae
	}
	return -1, ae
}

// follows reports whether a next-page link stays in the collection it came from.
// Without this, a link could ask a vault for the value of a secret. Azure
// Resource Manager changes the path between pages, so there it is enough that
// the link stays in the subscription.
func follows(first, next string) bool {
	a, errA := url.Parse(first)
	b, errB := url.Parse(next)
	if errA != nil || errB != nil {
		return false
	}
	if a.Host != armHost {
		return a.EscapedPath() == b.EscapedPath()
	}
	parts := strings.SplitN(a.Path, "/", 4) // "", "subscriptions", its ID, the rest
	within := strings.ToLower(strings.Join(parts[:min(len(parts), 3)], "/") + "/")
	return strings.HasPrefix(strings.ToLower(b.Path), within) && !strings.Contains(b.Path, "/../")
}

// list reads every page of a collection. With an error, it returns what it had
// read. An answer without a list is an error, and not an empty list.
func list[T any](ctx context.Context, s *site, address string) (all []T, err error) {
	first, seen := address, map[string]bool{}
	for address != "" {
		if len(seen) == maxPages || len(all) > maxItems || seen[address] {
			return all, errPages
		}
		seen[address] = true
		var page struct {
			Value json.RawMessage `json:"value"`
			Next  string          `json:"nextLink"`
		}
		if err := s.get(ctx, address, &page); err != nil {
			return all, err
		}
		var items []T
		if len(bytes.TrimSpace(page.Value)) == 0 || json.Unmarshal(page.Value, &items) != nil {
			return all, errAnswer
		}
		all = append(all, items...) // a page can be empty and still have a next one
		if page.Next != "" && !follows(first, page.Next) {
			return all, errAddress
		}
		address = page.Next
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
