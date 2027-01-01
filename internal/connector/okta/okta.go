// Package okta connects to one Okta org through its management API.
//
// It reads only. Every address, scope and limit below comes from Okta's public
// documentation; docs/okta-calls.md records which of them have been proven
// against a real org.
package okta

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/netguard"
)

// Connector is the Okta connector.
type Connector struct {
	// client returns an HTTP client that reaches only the given host.
	client func(host string) *http.Client
	// wait is replaced in tests.
	wait func(context.Context, time.Duration) error
}

// New returns a connector that reaches only the Okta org of each connection.
func New() *Connector {
	return &Connector{func(host string) *http.Client { return netguard.Client(host) }, sleep}
}

// NewWithClient returns a connector that uses client, for tests.
func NewWithClient(client *http.Client) *Connector {
	return &Connector{func(string) *http.Client { return client }, sleep}
}

var (
	host     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.(okta|oktapreview|okta-emea)\.com$`)
	clientID = regexp.MustCompile(`^0oa[0-9A-Za-z]{17}$`)
)

// validHost accepts an org's own address and not that of its Admin Console,
// which does not answer API requests.
func validHost(h string) bool {
	name, _, _ := strings.Cut(h, ".")
	return host.MatchString(h) && !strings.HasSuffix(name, "-admin")
}

// Describe implements connector.Connector.
func (*Connector) Describe() connector.Descriptor {
	d := connector.Descriptor{
		ID:              "okta",
		Name:            "Okta",
		Description:     "Applications in one Okta org and the certificates they sign with. Client secrets and keys if you choose.",
		UsesCertificate: true,
		PublicKeyOnly:   true,
		Fields: []connector.Field{
			{Key: "domain", Label: "Okta domain", Format: "host", Required: true, Fixed: true, Valid: validHost, Example: "example.okta.com",
				Help: "Your org's own address, without “-admin”. A custom domain does not work here."},
			{Key: "client_id", Label: "Client ID", Format: "text", Required: true, Valid: clientID.MatchString, Example: "0oa1gjh63g214q0Hq0g4",
				Help: "On the application's General tab. Use an application made only for Keyphoenix."},
			{Key: "client_credentials", Label: "Also list client secrets and public keys", Format: "boolean",
				Help: "Okta gives these no expiry date. Reading them needs the Okta permission “View client credentials”, which in some orgs shows whole secrets. Keyphoenix never keeps them, but whoever stole its key could read them."},
		},
	}
	for _, k := range connector.Kinds {
		for _, c := range connector.Capabilities {
			s := connector.Support{Kind: k, Capability: c, Level: connector.Supported}
			switch {
			case k.InVault():
				s.Level, s.Reason = connector.Unavailable, connector.NoVault
			case c.Writes():
				s.Level, s.Reason = connector.Unavailable, "This release is read-only."
			case c == connector.Health:
				s.Level, s.Reason = connector.Unavailable, "Arrives with the renewal workflow."
			case c == connector.Dependencies:
				s.Level, s.Reason = connector.Partial, "Shows assigned groups, and applications that sign with the same certificate. Okta does not know which systems use a credential."
			case c == connector.Metadata && k == connector.SAMLCertificate:
				s.Level, s.Reason = connector.Partial, "Okta does not say who is responsible for an application."
			case c == connector.Metadata:
				s.Level, s.Reason = connector.Partial, "Okta sets no expiry date for these, and does not say who is responsible for an application."
			case c == connector.Discovery && k == connector.ClientSecret:
				s.Level, s.Reason = connector.Partial, "Only if the connection is set to list client secrets."
			case c == connector.Discovery && k == connector.Certificate:
				s.Level, s.Reason = connector.Partial, "Public keys that applications sign in with, if the connection is set to list them and Okta stores them. Okta calls them keys and holds no certificate."
			}
			d.Capabilities = append(d.Capabilities, s)
		}
	}
	return d
}

const (
	readApps  = "okta.apps.read"
	readRoles = "okta.roles.read"
	docs      = "https://developer.okta.com/docs/api/openapi/okta-management/management/"
)

// writeScopes would each let Keyphoenix change something that matters. Only a
// super administrator can list what an application was granted, and Keyphoenix
// must not be one, so the test asks for each of these and expects a refusal.
var writeScopes = []string{"okta.apps.manage", "okta.appGrants.manage", "okta.roles.manage", "okta.users.manage",
	"okta.groups.manage", "okta.policies.manage", "okta.apiTokens.manage", "okta.idps.manage", "okta.authorizationServers.manage",
	"okta.clients.manage", "okta.orgs.manage", "okta.sessions.manage", "okta.eventHooks.manage", "okta.inlineHooks.manage",
	"okta.trustedOrigins.manage", "okta.networkZones.manage", "okta.authenticators.manage"}

// anyItem decodes nothing: a check needs to know that a call works, not what it
// returns.
type anyItem struct{}

type probe struct {
	connector.Check
	path string
	// run replaces the plain "GET and expect a list" test.
	run func(context.Context) (connector.CheckOutcome, string, error)
}

// Check implements connector.Connector.
func (c *Connector) Check(ctx context.Context, t connector.Target) []connector.Check {
	client := c.client(t.Config["domain"])
	defer client.CloseIdleConnections()
	signin := connector.Check{ID: "sign_in", Name: "Sign in to Okta", Purpose: "Proves that Okta accepts Keyphoenix's key.",
		Permission: readApps, Required: true, Outcome: connector.Passed, Detail: "Okta accepted the key.",
		DocsURL: "https://developer.okta.com/docs/guides/implement-oauth-for-okta-serviceapp/main/"}
	s, err := c.signIn(ctx, client, t, readApps)
	if err != nil {
		signin.Outcome, signin.Detail = connector.Failed, explainSignIn(err)
	} else if s.scheme == "Bearer" {
		signin.Outcome, signin.Detail = connector.Attention, "Okta accepted the key, but whoever obtained one of its tokens could use it. Turn on “Require Demonstrating Proof of Possession (DPoP)” on the application's General tab."
	}

	self := "/api/v1/apps/" + t.Config["client_id"]
	keysOf := self // an application whose certificates can be read as a test
	credentials := t.Config["client_credentials"] == "true"
	probes := []probe{
		{Check: connector.Check{ID: "applications", Name: "Applications", Purpose: "Lists applications and which certificate each one signs with.",
			Call: "GET /api/v1/apps", Permission: readApps, Required: true, DocsURL: docs + "tags/application/other/listapplications"},
			run: func(ctx context.Context) (connector.CheckOutcome, string, error) {
				var found []app
				if _, err := s.get(ctx, "https://"+s.host+"/api/v1/apps?limit=200&includeNonDeleted=true", &found); err != nil {
					return "", "", err
				}
				if len(found) == 0 {
					return "", "", errEmpty // there is at least Keyphoenix's own
				}
				if i := slices.IndexFunc(found, func(a app) bool { return a.signs() && a.ID != "" }); i >= 0 {
					keysOf = "/api/v1/apps/" + string(found[i].ID)
				}
				return connector.Passed, "Okta answered the request.", nil
			}},
		{Check: connector.Check{ID: "saml_certificates", Name: "Signing certificates", Purpose: "Reads the certificates of an application and when they expire.",
			Call: "GET /api/v1/apps/{id}/credentials/keys", Permission: readApps, Required: true, DocsURL: docs + "tag/ApplicationCredentials/"},
			run: func(ctx context.Context) (connector.CheckOutcome, string, error) {
				var keys []signingKey
				if _, err := s.get(ctx, "https://"+s.host+keysOf+"/credentials/keys", &keys); err != nil {
					return "", "", err
				}
				if len(keys) == 0 && keysOf != self {
					return connector.MissingPermission, "Okta listed no certificate for an application that must have one. The administrator role may not show them.", nil
				}
				return connector.Passed, "Okta answered the request.", nil
			}},
		{Check: connector.Check{ID: "own_access", Name: "Keyphoenix's own access", Purpose: "Asks Okta for permission to make changes, and expects a refusal. Okta's System Log shows these refused requests.",
			Call: "POST /oauth2/v1/token", Required: true, DocsURL: "https://developer.okta.com/docs/api/oauth2/"},
			run: func(ctx context.Context) (connector.CheckOutcome, string, error) { return ownAccess(ctx, s) }},
		{Check: connector.Check{ID: "client_secrets", Name: "Client secrets", Purpose: "Lists when each client secret was created. Never its value.",
			Call: "GET /api/v1/apps/{id}/credentials/secrets", Permission: readApps, Required: credentials, DocsURL: docs + "tags/applicationssopublickeys/other/listoauth2clientsecrets"},
			path: self + "/credentials/secrets"},
		{Check: connector.Check{ID: "public_keys", Name: "Public keys", Purpose: "Lists the keys that applications sign in with.",
			Call: "GET /api/v1/apps/{id}/credentials/jwks", Permission: readApps, Required: credentials, DocsURL: docs + "tags/applicationssopublickeys/other/listjwk"},
			run: func(ctx context.Context) (connector.CheckOutcome, string, error) {
				_, err := s.get(ctx, "https://"+s.host+self+"/credentials/jwks", &keySet{})
				return connector.Passed, "Okta answered the request.", err
			}},
		{Check: connector.Check{ID: "groups", Name: "Assigned groups", Purpose: "Shows which groups lose access when an application stops working.",
			Call: "GET /api/v1/apps/{id}/groups", Permission: readApps, DocsURL: docs + "tags/applicationgroups/other/listapplicationgroupassignments"},
			path: self + "/groups?limit=20"},
		{Check: connector.Check{ID: "own_role", Name: "Keyphoenix's administrator role", Purpose: "Confirms that Keyphoenix is not a super administrator.",
			Call: "GET /oauth2/v1/clients/{id}/roles", Permission: readRoles, DocsURL: docs + "tags/roleassignmentclient/other/listrolesforclient"},
			run: func(ctx context.Context) (connector.CheckOutcome, string, error) { return ownRole(ctx, s) }},
	}

	out := []connector.Check{signin}
	for _, p := range probes {
		var callErr error
		switch {
		case err != nil:
			p.Outcome, p.Detail = connector.Skipped, "Not tested, because the sign-in failed."
		case !credentials && (p.ID == "client_secrets" || p.ID == "public_keys"):
			p.Outcome, p.Detail = connector.Skipped, "Off by default. Turn on “Also list client secrets and public keys” in this connection's settings to include them."
		case p.run != nil:
			p.Outcome, p.Detail, callErr = p.run(ctx)
		default:
			_, callErr = s.get(ctx, "https://"+s.host+p.path, &[]anyItem{})
			p.Outcome, p.Detail = connector.Passed, "Okta answered the request."
		}
		if callErr != nil {
			p.Outcome, p.Detail = explain(callErr)
		}
		if p.ID == "own_role" && p.Outcome == connector.Failed && callErr == nil {
			p.Required = true // a role that must not be used, as opposed to one that could not be read
		}
		out = append(out, p.Check)
	}
	return out
}

// ownAccess asks for each scope that allows changes. A token that Okta gives out
// anyway is thrown away unused, together with the only key that could use it.
func ownAccess(ctx context.Context, s *session) (connector.CheckOutcome, string, error) {
	var granted []string
	for _, scope := range writeScopes {
		_, err := s.as(ctx, scope)
		var ae *apiError
		switch {
		case err == nil:
			granted = append(granted, scope)
		case errors.As(err, &ae) && ae.Code == "invalid_scope":
		default:
			return "", "", err // neither granted nor refused: it must not read as a pass
		}
	}
	if len(granted) > 0 {
		return connector.Failed, "Keyphoenix must not be able to change anything. Revoke on the application's Okta API Scopes tab: " + strings.Join(granted, ", ") + ".", nil
	}
	return connector.Passed, fmt.Sprintf("Okta refused all %d permissions to make changes.", len(writeScopes)), nil
}

// ownRole reads the role that Keyphoenix was assigned. The scopes should already
// keep it from changing anything, but not every scope can be tested, so a role
// that may change everything is refused. Any other broad one is a warning.
func ownRole(ctx context.Context, s *session) (connector.CheckOutcome, string, error) {
	s, err := s.as(ctx, readRoles)
	var ae *apiError
	if errors.As(err, &ae) && ae.Code == "invalid_scope" {
		return connector.MissingPermission, "Grant " + readRoles + " on the application's Okta API Scopes tab, or check the role on its Admin roles tab yourself.", nil
	} else if err != nil {
		return "", "", err
	}
	type role struct {
		Type string `json:"type"`
	}
	roles, err := list[role](ctx, s, "https://"+s.host+"/oauth2/v1/clients/"+s.client+"/roles")
	if err != nil {
		if errors.As(err, &ae) && ae.Status == http.StatusForbidden {
			return connector.MissingPermission, "Okta does not let this role see role assignments. Add the permission “View roles, resources, and admin assignments”, or check the application's Admin roles tab yourself.", nil
		}
		return "", "", err
	}
	for _, r := range roles {
		if r.Type == "SUPER_ADMIN" || r.Type == "ORG_ADMIN" {
			return connector.Failed, "Keyphoenix must not be able to change anything. Replace its administrator role (" + r.Type + ") with a custom role that can only view applications.", nil
		}
	}
	for _, r := range roles {
		if r.Type != "CUSTOM" && r.Type != "READ_ONLY_ADMIN" {
			return connector.Attention, "Keyphoenix has a broader administrator role than it needs. Replace it with a custom role that can only view applications.", nil
		}
	}
	return connector.Passed, "Keyphoenix has only a custom or read-only role.", nil
}

func stopped(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func explainSignIn(err error) string {
	var ae *apiError
	switch {
	case stopped(err):
		return "Stopped before Okta answered."
	case errors.Is(err, errAddress):
		return "The Okta domain or client ID in the settings cannot be used."
	case errors.Is(err, errAnswer), errors.Is(err, errEmpty):
		return "Okta's answer to the sign-in was not what Keyphoenix expects."
	case !errors.As(err, &ae):
		return "Okta could not be reached. Check the Okta domain, and that this server can open HTTPS connections to it."
	}
	text := "Okta refused the sign-in."
	switch {
	case ae.Code == "invalid_client":
		text = "Okta does not know this key or this client ID. Add the public key from this page to the application in Okta, check the client ID, and test again."
	case ae.Code == "invalid_scope":
		text = "Grant " + readApps + " on the application's Okta API Scopes tab, then test again."
	case ae.Code == "unauthorized_client":
		text = "This application may not sign in this way. Create it in Okta as an API Services application."
	case ae.Status == http.StatusNotFound:
		text = "Okta found no org at this address. Check the Okta domain."
	case ae.Status == http.StatusTooManyRequests:
		text = "Okta is limiting requests. Try again in a few minutes."
	}
	return fmt.Sprintf("%s (%d %s)", text, ae.Status, ae.Code)
}

func explain(err error) (connector.CheckOutcome, string) {
	const role = "Assign an administrator role that can view all applications, on the application's Admin roles tab in Okta."
	var ae *apiError
	if !errors.As(err, &ae) {
		switch {
		case stopped(err):
			return connector.Failed, "Stopped before Okta answered."
		case errors.Is(err, errEmpty):
			return connector.MissingPermission, "Okta accepted the request but showed nothing, which is how it treats an application without a role. " + role
		}
		return connector.Failed, err.Error() + "."
	}
	code := fmt.Sprintf(" (%d %s)", ae.Status, ae.Code)
	switch ae.Status {
	case http.StatusForbidden:
		return connector.MissingPermission, role + code
	case http.StatusTooManyRequests:
		return connector.Failed, "Okta is limiting requests. Try again in a few minutes." + code
	case http.StatusNotFound:
		return connector.Failed, "Okta found nothing at this address. The administrator role may not cover this application." + code
	}
	return connector.Failed, "Okta returned an error." + code
}
