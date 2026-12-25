package entra

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"

	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/confidential"
	msalerrors "github.com/AzureAD/microsoft-authentication-library-for-go/apps/errors"

	"github.com/tkingovr/keyphoenix/internal/connector"
)

// The only two hosts this connector talks to: Microsoft's worldwide cloud.
const (
	loginHost = "login.microsoftonline.com"
	graphHost = "graph.microsoft.com"
)

const maxResponse = 16 << 20

// signInError carries Microsoft's error code. Its text never includes
// Microsoft's message, which can repeat request details.
type signInError struct{ code string }

func (e *signInError) Error() string { return "sign-in failed: " + e.code }

// graphError carries what is safe to keep from a failed call.
type graphError struct {
	Status int
	Code   string
}

func (e *graphError) Error() string {
	return fmt.Sprintf("Microsoft Graph returned %d %s", e.Status, e.Code)
}

var (
	aadCode = regexp.MustCompile(`AADSTS\d{4,7}`)
	oDataID = regexp.MustCompile(`^[A-Za-z0-9_.]{1,100}$`)
	// objectID is the form of a directory object's ID. One is placed in a
	// request address, so nothing else may pass.
	objectID = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
)

// maxPages bounds one listing, so that an endless chain of next-page links ends.
const maxPages = 1000

// list reads every page of a Graph collection. A next-page link is checked like
// any other address before the token is sent to it.
func list[T any](ctx context.Context, g *graph, address string) ([]T, error) {
	var all []T
	for pages := 0; address != ""; pages++ {
		if pages == maxPages {
			return nil, errors.New("Microsoft Graph sent more pages than expected")
		}
		var page struct {
			Value []T    `json:"value"`
			Next  string `json:"@odata.nextLink"`
		}
		if err := g.get(ctx, address, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Value...)
		address = page.Next
	}
	return all, nil
}

// graph makes read-only calls. It has no method that can change anything.
type graph struct {
	http  *http.Client
	token string
	// wait is replaced in tests.
	wait func(context.Context, time.Duration) error
}

func signIn(ctx context.Context, client *http.Client, t connector.Target) (*graph, error) {
	if t.Identity == nil {
		return nil, errors.New("no certificate")
	}
	cred, err := confidential.NewCredFromCert([]*x509.Certificate{t.Identity.Certificate}, t.Identity.Key)
	if err != nil {
		return nil, errors.New("the certificate cannot be used")
	}
	authority := "https://" + loginHost + "/" + url.PathEscape(t.Config["tenant_id"])
	app, err := confidential.New(authority, t.Config["client_id"], cred,
		confidential.WithHTTPClient(client), confidential.WithInstanceDiscovery(false))
	if err != nil {
		return nil, errors.New("the tenant or client ID cannot be used")
	}
	res, err := app.AcquireTokenByCredential(ctx, []string{"https://" + graphHost + "/.default"})
	if err != nil {
		return nil, cleanSignInError(err)
	}
	return &graph{http: client, token: res.AccessToken, wait: sleep}, nil
}

func cleanSignInError(err error) error {
	if code := aadCode.FindString(err.Error()); code != "" {
		return &signInError{code}
	}
	var call msalerrors.CallErr
	if errors.As(err, &call) && call.Resp != nil {
		if code := aadCode.FindString(call.Verbose()); code != "" {
			return &signInError{code}
		}
		return &signInError{fmt.Sprintf("HTTP %d", call.Resp.StatusCode)}
	}
	return errors.New("Microsoft's sign-in service could not be reached")
}

// get reads a Graph address into out, which must list only the fields it wants.
// Fields such as passwordCredentials.hint, the first characters of a secret,
// are then dropped while the answer is being read.
func (g *graph) get(ctx context.Context, address string, out any) error {
	u, err := url.Parse(address)
	// Also covers next-page links, which come from the response.
	if err != nil || u.Scheme != "https" || u.Host != graphHost || u.User != nil {
		return errors.New("address is not Microsoft Graph")
	}
	for attempt := 0; ; attempt++ {
		retryAfter, err := g.once(ctx, u, out)
		if err == nil || retryAfter < 0 || attempt == 3 {
			return err
		}
		if retryAfter == 0 {
			retryAfter = time.Second << attempt
		}
		if retryAfter > 30*time.Second {
			return err
		}
		if err := g.wait(ctx, retryAfter); err != nil {
			return err
		}
	}
}

// once returns a negative duration when trying again would not help.
func (g *graph) once(ctx context.Context, u *url.URL, out any) (time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return -1, err
	}
	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("Accept", "application/json")
	resp, err := g.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return -1, ctx.Err()
		}
		return -1, errors.New("Microsoft Graph could not be reached")
	}
	defer resp.Body.Close()
	body := io.LimitReader(resp.Body, maxResponse)
	if resp.StatusCode == http.StatusOK {
		if err := json.NewDecoder(body).Decode(out); err != nil {
			return -1, errors.New("Microsoft Graph sent an answer that could not be read")
		}
		return 0, nil
	}
	var e struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.NewDecoder(body).Decode(&e)
	ge := &graphError{Status: resp.StatusCode, Code: "unknown"}
	if oDataID.MatchString(e.Error.Code) {
		ge.Code = e.Error.Code
	}
	switch resp.StatusCode {
	case http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		s, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		return time.Duration(max(s, 0)) * time.Second, ge
	}
	return -1, ge
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}
