// Package keyvault connects to the vaults in one Azure subscription.
//
// It reads names and dates only. No address in this package returns the value of
// a secret, and a vault where Keyphoenix could read one is not read at all.
// Every address, permission and limit comes from Microsoft's public
// documentation; docs/azure-key-vault-calls.md records which of them have been
// proven against a real subscription.
package keyvault

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/connector/microsoft"
	"github.com/tkingovr/keyphoenix/internal/netguard"
)

// Connector is the Azure Key Vault connector.
type Connector struct {
	// client returns an HTTP client that reaches only the given hosts.
	client func(hosts ...string) *http.Client
	// wait is replaced in tests.
	wait func(context.Context, time.Duration) error
}

// New returns a connector that reaches Microsoft's sign-in service, Azure
// Resource Manager and, one at a time, the vaults that it lists.
func New() *Connector { return &Connector{netguard.Client, sleep} }

// NewWithClient returns a connector that uses client, for tests.
func NewWithClient(client *http.Client) *Connector {
	return &Connector{func(...string) *http.Client { return client }, sleep}
}

// Describe implements connector.Connector.
func (*Connector) Describe() connector.Descriptor {
	d := connector.Descriptor{
		ID:              "azure_key_vault",
		Name:            "Azure Key Vault",
		Description:     "Secrets, keys and certificates in the vaults of one Azure subscription, by name and date. Never their values.",
		UsesCertificate: true,
		Fields: []connector.Field{
			{Key: "tenant_id", Label: "Directory (tenant) ID", Format: "guid", Required: true, Fixed: true,
				Help: "On the app registration's Overview page in the Entra admin center."},
			{Key: "client_id", Label: "Application (client) ID", Format: "guid", Required: true,
				Help: "On the same page. Use an app registration made only for this connection."},
			{Key: "subscription_id", Label: "Subscription ID", Format: "guid", Required: true, Fixed: true,
				Help: "On the subscription's Overview page in the Azure portal. Add one connection for each subscription."},
		},
	}
	for _, k := range connector.Kinds {
		for _, c := range connector.Capabilities {
			s := connector.Support{Kind: k, Capability: c, Level: connector.Unavailable}
			switch {
			case k == connector.ClientSecret || k == connector.SAMLCertificate:
				s.Reason = "Azure Key Vault does not say what a secret or certificate is used for. It is listed as a stored secret or a certificate."
			case c.Writes():
				s.Reason = "This release is read-only."
			case c == connector.Health:
				s.Reason = "Arrives with the renewal workflow."
			case c == connector.Dependencies:
				s.Reason = "Azure Key Vault does not list which systems use a secret."
			case c == connector.Metadata && k == connector.Certificate:
				s.Level, s.Reason = connector.Partial, "Azure Key Vault does not say who is responsible. Keyphoenix does not read yet whether a certificate renews itself."
			case c == connector.Metadata:
				s.Level, s.Reason = connector.Partial, "An expiry date is known only if somebody set one. Azure Key Vault does not say who is responsible."
			default:
				s.Level = connector.Supported
			}
			d.Capabilities = append(d.Capabilities, s)
		}
	}
	return d
}

const (
	docsREST = "https://learn.microsoft.com/en-us/rest/api/"
	reader   = "Key Vault Reader"
	// A test must end within a minute and a half, so it looks at the first
	// vaults only. A scan looks at each one before reading it.
	maxTested = 25
	// maxTried is how many vaults a test tries to read until one answers.
	maxTried = 5
)

// Check implements connector.Connector.
func (c *Connector) Check(ctx context.Context, t connector.Target) []connector.Check {
	signin := connector.Check{ID: "sign_in", Name: "Sign in to Microsoft", Purpose: "Proves that Microsoft accepts Keyphoenix's certificate.",
		Required: true, Outcome: connector.Passed, Detail: "Microsoft accepted the certificate.",
		DocsURL: "https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow"}
	listing := connector.Check{ID: "vaults", Name: "Vaults", Purpose: "Lists the vaults in the subscription.",
		Call: callVaults, Permission: reader, Required: true, DocsURL: docsREST + "keyvault/keyvault/vaults/list-by-subscription"}
	access := connector.Check{ID: "own_access", Name: "Keyphoenix's own access",
		Purpose: "Confirms that Keyphoenix can neither read the value of a secret nor change anything.",
		Call:    callPermissions, Permission: reader, Required: true, DocsURL: docsREST + "authorization/permissions/list-for-resource"}
	contents := make([]connector.Check, len(collections))
	for i, l := range collections {
		contents[i] = connector.Check{ID: l.path, Name: strings.ToUpper(l.name[:1]) + l.name[1:], Purpose: "Lists the names of " + l.name + " and when they expire.",
			Call: l.call(), Permission: reader, Required: true, DocsURL: docsREST + "keyvault/" + l.path + "/get-" + l.path + "/get-" + l.path}
	}
	skip := func(why string, checks ...*connector.Check) {
		for _, c := range checks {
			c.Outcome, c.Detail = connector.Skipped, why
		}
	}
	rest := []*connector.Check{&contents[0], &contents[1], &contents[2]}

	s, err := c.signIn(ctx, t)
	if err != nil {
		signin.Outcome, signin.Detail = connector.Failed, microsoft.Explain(err)
		skip("Not tested, because the sign-in failed.", append(rest, &listing, &access)...)
	} else {
		var vaults []vault
		subscription := t.Config["subscription_id"]
		arm := s.at(armHost)
		vaults, listing.Outcome, listing.Detail = findVaults(ctx, arm, subscription)
		if listing.Outcome != connector.Passed {
			skip("Not tested, because no vault could be listed.", append(rest, &access)...)
		} else {
			var readable []vault
			readable, access.Outcome, access.Detail = ownAccess(ctx, arm, subscription, vaults)
			for i, l := range collections {
				contents[i].Outcome, contents[i].Detail = tryList(ctx, s, l, readable)
			}
		}
	}
	return append([]connector.Check{signin, listing, access}, contents...)
}

func findVaults(ctx context.Context, arm *site, subscription string) ([]vault, connector.CheckOutcome, string) {
	listed, err := list[vault](ctx, arm, vaultsAddress(subscription))
	if err != nil {
		outcome, detail := explain(err)
		return nil, outcome, detail
	}
	var vaults []vault
	for _, v := range listed {
		if v.usable(subscription) {
			vaults = append(vaults, v)
		}
	}
	if len(vaults) == 0 {
		return nil, connector.MissingPermission, "Azure listed no vault. That is also how it answers when Keyphoenix has no role. " + assign
	}
	return vaults, connector.Passed, fmt.Sprintf("Azure listed %d vault(s).", len(vaults))
}

// ownAccess judges Keyphoenix's access to each vault, and returns those that a
// scan would read.
func ownAccess(ctx context.Context, arm *site, subscription string, vaults []vault) ([]vault, connector.CheckOutcome, string) {
	var readable []vault
	var excessive, unread []string
	for i := range vaults[:min(len(vaults), maxTested)] {
		v := &vaults[i]
		excess, problem, err := v.excess(ctx, arm, subscription)
		if err != nil {
			outcome, detail := explain(err)
			return nil, outcome, "Vault " + v.Name + ": " + detail
		}
		switch why := v.unreachable(); {
		case len(excess) > 0:
			excessive = append(excessive, v.Name+" ("+some(excess)+")")
		case why != "":
			unread = append(unread, "Vault "+v.Name+": "+why)
		case problem != "":
			unread = append(unread, "Vault "+v.Name+": "+problem)
		default:
			readable = append(readable, *v)
		}
	}
	if len(excessive) > 0 {
		return readable, connector.Failed, "Keyphoenix must not be able to read secret values or change anything. Leave it only the role " + reader +
			", and in a vault with access policies only List. It has more in: " + some(excessive) + "."
	}
	if len(unread) > 0 {
		return readable, connector.Attention, "Scans leave out what they cannot read. " + strings.Join(unread[:min(len(unread), 5)], " ")
	}
	detail := "Keyphoenix can read only names and dates."
	if len(vaults) > maxTested {
		detail += fmt.Sprintf(" This was tested for %d of %d vaults. A scan tests each vault before reading it.", maxTested, len(vaults))
	}
	return readable, connector.Passed, detail
}

// tryList tries one list in a few vaults until one of them answers.
func tryList(ctx context.Context, s *session, l collection, vaults []vault) (connector.CheckOutcome, string) {
	outcome, detail := connector.Failed, "There is no vault that Keyphoenix may read. See “Keyphoenix's own access”."
	for i := range vaults[:min(len(vaults), maxTried)] {
		v := &vaults[i]
		// One page is enough to know that the list can be read.
		err := s.at(v.host()).get(ctx, l.address(v)+"&maxresults=1", &struct{}{})
		if err == nil {
			return connector.Passed, "The vault " + v.Name + " answered the request."
		}
		outcome, detail = explain(err)
		detail = "Vault " + v.Name + ": " + detail
	}
	return outcome, detail
}

const assign = "Assign the role " + reader + " to Keyphoenix's application, on the subscription or on single vaults, then wait a few minutes and test again."

func stopped(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// network reports whether a vault refused where a request came from.
func network(e *apiError) bool {
	return e.Inner == "ForbiddenByFirewall" || e.Inner == "ForbiddenByConnection"
}

func explain(err error) (connector.CheckOutcome, string) {
	var se *microsoft.SignInError
	var ae *apiError
	switch {
	case stopped(err):
		return connector.Failed, "Stopped before Azure answered."
	case errors.As(err, &se):
		return connector.Failed, microsoft.Explain(err)
	case errors.Is(err, errUnreachable):
		return connector.Failed, "Azure could not be reached. Check that this server can open HTTPS connections to it. A vault that has only a private address cannot be read."
	case !errors.As(err, &ae):
		return connector.Failed, err.Error() + "."
	}
	code := fmt.Sprintf(" (%d %s)", ae.Status, ae.code())
	switch {
	case ae.Status == http.StatusForbidden && network(ae):
		return connector.Failed, "Its firewall refuses this server. Allow this server's public address in the vault's network settings." + code
	case ae.Status == http.StatusForbidden && ae.Inner == "ForbiddenByPolicy":
		return connector.MissingPermission, "Its access policy for Keyphoenix must allow List for keys, secrets and certificates." + code
	case ae.Status == http.StatusForbidden:
		return connector.MissingPermission, assign + code
	case ae.Status == http.StatusUnauthorized:
		return connector.Failed, "Azure did not accept the sign-in. The subscription or vault may belong to another tenant." + code
	case ae.Status == http.StatusNotFound:
		return connector.Failed, "Azure found nothing at this address. Check the subscription ID." + code
	case ae.Status == http.StatusTooManyRequests:
		return connector.Failed, "Azure is limiting requests. Try again in a few minutes." + code
	}
	return connector.Failed, "Azure returned an error." + code
}
