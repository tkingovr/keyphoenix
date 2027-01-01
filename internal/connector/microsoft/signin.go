// Package microsoft signs in to Microsoft's services with a certificate. The
// connectors for Entra and Azure share it.
package microsoft

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/confidential"
	msalerrors "github.com/AzureAD/microsoft-authentication-library-for-go/apps/errors"

	"github.com/tkingovr/keyphoenix/internal/connector"
)

// LoginHost is the sign-in service of Microsoft's worldwide cloud.
const LoginHost = "login.microsoftonline.com"

// SignInError carries Microsoft's error code. Its text never includes
// Microsoft's message, which can repeat request details.
type SignInError struct{ Code string }

func (e *SignInError) Error() string { return "sign-in failed: " + e.Code }

var aadCode = regexp.MustCompile(`AADSTS\d{4,7}`)

// Login gets tokens for one application in one tenant.
type Login struct{ app confidential.Client }

// NewLogin prepares a sign-in with the target's certificate and its settings
// tenant_id and client_id. client must be able to reach LoginHost.
func NewLogin(client *http.Client, t connector.Target) (*Login, error) {
	if t.Identity == nil {
		return nil, errors.New("no certificate")
	}
	cred, err := confidential.NewCredFromCert([]*x509.Certificate{t.Identity.Certificate}, t.Identity.Key)
	if err != nil {
		return nil, errors.New("the certificate cannot be used")
	}
	authority := "https://" + LoginHost + "/" + url.PathEscape(t.Config["tenant_id"])
	app, err := confidential.New(authority, t.Config["client_id"], cred,
		confidential.WithHTTPClient(client), confidential.WithInstanceDiscovery(false))
	if err != nil {
		return nil, errors.New("the tenant or client ID cannot be used")
	}
	return &Login{app}, nil
}

// Token gets a token for one service, such as https://graph.microsoft.com, and
// says when it ends.
func (l *Login) Token(ctx context.Context, service string) (string, time.Time, error) {
	res, err := l.app.AcquireTokenByCredential(ctx, []string{service + "/.default"})
	if err != nil {
		return "", time.Time{}, cleanSignInError(err)
	}
	return res.AccessToken, res.ExpiresOn, nil
}

func cleanSignInError(err error) error {
	if code := aadCode.FindString(err.Error()); code != "" {
		return &SignInError{code}
	}
	var call msalerrors.CallErr
	if errors.As(err, &call) && call.Resp != nil {
		if code := aadCode.FindString(call.Verbose()); code != "" {
			return &SignInError{code}
		}
		return &SignInError{fmt.Sprintf("HTTP %d", call.Resp.StatusCode)}
	}
	return errors.New("Microsoft's sign-in service could not be reached")
}

// Explain says what an administrator can do about a failed sign-in.
func Explain(err error) string {
	var se *SignInError
	if !errors.As(err, &se) {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return "Stopped before Microsoft answered."
		}
		return "Microsoft's sign-in service could not be reached. Check that this server can open HTTPS connections to " + LoginHost + "."
	}
	text := map[string]string{
		"AADSTS90002":   "Microsoft found no tenant with this ID. Check the directory (tenant) ID.",
		"AADSTS900023":  "Microsoft found no tenant with this ID. Check the directory (tenant) ID.",
		"AADSTS700016":  "This tenant has no application with this ID. Check the application (client) ID.",
		"AADSTS700027":  "Microsoft does not know this certificate. Upload the certificate from this page to the app registration, then wait a minute and test again.",
		"AADSTS7000222": "Microsoft says the credential has expired. Create a new certificate for this connection.",
		"AADSTS7000112": "The application is turned off in this tenant.",
		"AADSTS7000229": "The application has no service principal in this tenant. Grant admin consent, then test again.",
	}[se.Code]
	if text == "" {
		text = "Microsoft refused the sign-in."
	}
	return text + " (" + se.Code + ")"
}
