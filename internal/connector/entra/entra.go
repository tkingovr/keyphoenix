// Package entra connects to Microsoft Entra ID through Microsoft Graph.
//
// It reads only. Every address, permission and limit below comes from
// Microsoft's public documentation; docs/entra-graph-calls.md records which of
// them have been proven against a real tenant.
package entra

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/netguard"
)

// Connector is the Microsoft Entra connector.
type Connector struct {
	http *http.Client
	// wait is replaced in tests.
	wait func(context.Context, time.Duration) error
}

// New returns a connector that can reach only Microsoft's sign-in and Graph hosts.
func New() *Connector { return NewWithClient(netguard.Client(loginHost, graphHost)) }

// NewWithClient returns a connector that uses client, for tests.
func NewWithClient(client *http.Client) *Connector { return &Connector{client, sleep} }

// Describe implements connector.Connector.
func (*Connector) Describe() connector.Descriptor {
	d := connector.Descriptor{
		ID:              "entra",
		Name:            "Microsoft Entra ID",
		Description:     "App registrations and enterprise applications in one Entra tenant, read through Microsoft Graph.",
		UsesCertificate: true,
		Fields: []connector.Field{
			{Key: "tenant_id", Label: "Directory (tenant) ID", Format: "guid", Required: true, Fixed: true,
				Help: "On the app registration's Overview page in the Entra admin center."},
			{Key: "client_id", Label: "Application (client) ID", Format: "guid", Required: true,
				Help: "On the same page. Use an app registration made only for Keyphoenix."},
			{Key: "test_preview", Label: "Test preview reports", Format: "boolean",
				Help: "Also test Microsoft's preview report on when each credential was last used. Microsoft does not support it for production."},
		},
	}
	for _, k := range connector.Kinds {
		for _, c := range connector.Capabilities {
			s := connector.Support{Kind: k, Capability: c, Level: connector.Supported}
			switch {
			case c.Writes():
				s.Level, s.Reason = connector.Unavailable, "This release is read-only."
			case c == connector.Metadata:
				s.Level, s.Reason = connector.Partial, "Entra does not say when a credential was created, who created it or where it is stored."
			case c == connector.Dependencies:
				s.Level, s.Reason = connector.Partial, "Inferred from the access granted in Entra. Entra does not know which systems use a credential."
			case c == connector.Health:
				s.Level, s.Reason = connector.Unavailable, "Arrives with the renewal workflow."
			}
			d.Capabilities = append(d.Capabilities, s)
		}
	}
	return d
}

const (
	v1       = "https://" + graphHost + "/v1.0"
	beta     = "https://" + graphHost + "/beta"
	docs     = "https://learn.microsoft.com/en-us/graph/api/"
	graphApp = "00000003-0000-0000-c000-000000000000" // Microsoft Graph's own client ID
)

// Permissions this connector can make use of. Any other is more than it needs.
var usefulPermissions = []string{"Application.Read.All", grantsPermission, "User.Read.All", "AuditLog.Read.All", "Policy.Read.All", rolesPermission}

// rolesPermission lets Keyphoenix see whether it was given an Entra role.
const rolesPermission = "RoleManagement.Read.Directory"

// grantsPermission lets Keyphoenix see what applications may do on behalf of people.
const grantsPermission = "Directory.Read.All"

// readOnly matches names such as Application.Read.All and User.ReadBasic.All, but
// not Application.ReadWrite.All or Mail.Send.
var readOnly = regexp.MustCompile(`^[A-Za-z-]+\.Read(Basic)?(\.[A-Za-z]+)*$`)

// anyItem decodes nothing: a check needs to know that a call works, not what it
// returns. Secret hints and people's names are never stored.
type anyItem struct{}

type probe struct {
	connector.Check
	address string
	// run replaces the plain "GET and expect 200" test.
	run func(ctx context.Context, g *graph) (connector.CheckOutcome, string, error)
}

func probes(clientID string, preview bool) []probe {
	self := "(appId='" + clientID + "')"
	const read = "Application.Read.All"
	list := []probe{
		{Check: connector.Check{ID: "applications", Name: "App registrations", Purpose: "Lists app registrations with the expiry dates of their secrets and certificates.",
			Call: "GET /applications", Permission: read, Required: true, DocsURL: docs + "application-list"},
			address: v1 + "/applications?$select=" + applicationFields + "&$top=1"},
		{Check: connector.Check{ID: "service_principals", Name: "Enterprise applications", Purpose: "Lists enterprise applications and their SAML signing certificates.",
			Call: "GET /servicePrincipals", Permission: read, Required: true, DocsURL: docs + "serviceprincipal-list"},
			address: v1 + "/servicePrincipals?$select=" + principalFields + "&$top=1"},
		{Check: connector.Check{ID: "application_owners", Name: "Owners of app registrations", Purpose: "Shows who is responsible for an app registration.",
			Call: "GET /applications/{id}/owners", Permission: read, Required: true, DocsURL: docs + "application-list-owners"},
			address: v1 + "/applications" + self + "/owners?$select=id,displayName"},
		{Check: connector.Check{ID: "service_principal_owners", Name: "Owners of enterprise applications", Purpose: "Shows who is responsible for an enterprise application.",
			Call: "GET /servicePrincipals/{id}/owners", Permission: read, Required: true, DocsURL: docs + "serviceprincipal-list-owners"},
			address: v1 + "/servicePrincipals" + self + "/owners?$select=id,displayName"},
		{Check: connector.Check{ID: "assigned_to", Name: "Who is assigned to an application", Purpose: "Helps to find what depends on an application.",
			Call: "GET /servicePrincipals/{id}/appRoleAssignedTo", Permission: read, Required: true, DocsURL: docs + "serviceprincipal-list-approleassignedto"},
			address: v1 + "/servicePrincipals" + self + "/appRoleAssignedTo?$top=1"},
		{Check: connector.Check{ID: "own_access", Name: "Keyphoenix's own access", Purpose: "Reads what an application may do, and confirms that Keyphoenix has no more access than it needs: no permission that can change anything, and no Entra role.",
			Call: "GET /servicePrincipals/{id}/appRoleAssignments, GET /roleManagement/directory/roleAssignments", Permission: read, Required: true, DocsURL: docs + "serviceprincipal-list-approleassignments"},
			run: func(ctx context.Context, g *graph) (connector.CheckOutcome, string, error) {
				return ownAccess(ctx, g, self)
			}},
		{Check: connector.Check{ID: "application_changes", Name: "Changes to app registrations", Purpose: "Lets later scans ask only for what changed.",
			Call: "GET /applications/delta", Permission: read, DocsURL: docs + "application-delta"},
			address: v1 + "/applications/delta?$select=id&$deltatoken=latest"},
		{Check: connector.Check{ID: "service_principal_changes", Name: "Changes to enterprise applications", Purpose: "Lets later scans ask only for what changed.",
			Call: "GET /servicePrincipals/delta", Permission: read, DocsURL: docs + "serviceprincipal-delta"},
			address: v1 + "/servicePrincipals/delta?$select=id&$deltatoken=latest"},
		{Check: connector.Check{ID: "owner_names", Name: "Owner names", Purpose: "Shows owners by name. Without it, Keyphoenix knows only their IDs.",
			Call: "GET /users", Permission: "User.Read.All", DocsURL: docs + "user-list"},
			address: v1 + "/users?$select=id&$top=1"},
		{Check: connector.Check{ID: "delegated_permissions", Name: "Delegated permissions", Purpose: "Shows what an application may do on behalf of people.",
			Call: "GET /oauth2PermissionGrants", Permission: grantsPermission, DocsURL: docs + "oauth2permissiongrant-list"},
			address: v1 + "/oauth2PermissionGrants"},
		{Check: connector.Check{ID: "sign_ins", Name: "Sign-in history", Purpose: "Shows whether people still use an application. Needs an Entra ID P1 or P2 license.",
			Call: "GET /auditLogs/signIns", Permission: "AuditLog.Read.All", DocsURL: docs + "signin-list"},
			address: v1 + "/auditLogs/signIns?$top=1"},
		{Check: connector.Check{ID: "credential_policy", Name: "Rules for new credentials", Purpose: "Shows whether the tenant blocks new secrets or limits how long they last.",
			Call: "GET /policies/defaultAppManagementPolicy", Permission: "Policy.Read.All", DocsURL: docs + "tenantappmanagementpolicy-get"},
			address: v1 + "/policies/defaultAppManagementPolicy"},
		{Check: connector.Check{ID: "credential_use", Name: "Last use of each credential (preview)", Purpose: "Shows when a secret or certificate last signed in.",
			Call: "GET /beta/reports/appCredentialSignInActivities", Permission: "AuditLog.Read.All", DocsURL: docs + "resources/appcredentialsigninactivity?view=graph-rest-beta"},
			address: beta + "/reports/appCredentialSignInActivities?$top=1"},
	}
	if !preview {
		last := &list[len(list)-1]
		last.Outcome, last.Detail = connector.Skipped, "Off by default, because Microsoft does not support this preview for production. Turn on “Test preview reports” to try it."
	}
	return list
}

// Check implements connector.Connector.
func (c *Connector) Check(ctx context.Context, t connector.Target) []connector.Check {
	signin := connector.Check{ID: "sign_in", Name: "Sign in to Microsoft", Purpose: "Proves that Microsoft accepts Keyphoenix's certificate.",
		Required: true, Outcome: connector.Passed, Detail: "Microsoft accepted the certificate.",
		DocsURL: "https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow"}
	list := probes(t.Config["client_id"], t.Config["test_preview"] == "true")
	out := make([]connector.Check, 0, len(list)+1)

	g, err := signIn(ctx, c.http, t)
	if err != nil {
		signin.Outcome, signin.Detail = connector.Failed, explainSignIn(err)
	}
	out = append(out, signin)
	for _, p := range list {
		switch {
		case p.Outcome != "":
		case err != nil:
			p.Outcome, p.Detail = connector.Skipped, "Not tested, because the sign-in failed."
		case p.run != nil:
			var runErr error
			if p.Outcome, p.Detail, runErr = p.run(ctx, g); runErr != nil {
				p.Outcome, p.Detail = explain(runErr, p.Permission)
			}
		default:
			if callErr := g.get(ctx, p.address, &anyItem{}); callErr != nil {
				p.Outcome, p.Detail = explain(callErr, p.Permission)
			} else {
				p.Outcome, p.Detail = connector.Passed, "Microsoft answered the request."
			}
		}
		out = append(out, p.Check)
	}
	return out
}

// ownAccess compares what Keyphoenix was granted with what it can use. Access
// reaches an application two ways: Graph permissions, and Entra roles such as
// Application Administrator. Both are read, on every page.
func ownAccess(ctx context.Context, g *graph, self string) (connector.CheckOutcome, string, error) {
	var me struct {
		ID string `json:"id"`
	}
	if err := g.get(ctx, v1+"/servicePrincipals"+self+"?$select=id", &me); err != nil {
		return "", "", err
	}
	if !objectID.MatchString(me.ID) {
		return "", "", errors.New("Microsoft Graph sent an answer that could not be read")
	}
	type grant struct {
		AppRoleID  string `json:"appRoleId"`
		ResourceID string `json:"resourceId"`
	}
	granted, err := list[grant](ctx, g, v1+"/servicePrincipals"+self+"/appRoleAssignments")
	if err != nil {
		return "", "", err
	}
	var msGraph struct {
		ID       string `json:"id"`
		AppRoles []struct {
			ID    string `json:"id"`
			Value string `json:"value"`
		} `json:"appRoles"`
	}
	if err := g.get(ctx, v1+"/servicePrincipals(appId='"+graphApp+"')?$select=id,appRoles", &msGraph); err != nil {
		return "", "", err
	}
	var excess, writes []string
	other := 0
	for _, a := range granted {
		name := ""
		for _, r := range msGraph.AppRoles {
			if a.ResourceID == msGraph.ID && r.ID == a.AppRoleID && oDataID.MatchString(strings.ReplaceAll(r.Value, "-", "_")) {
				name = r.Value
			}
		}
		if name == "" {
			other++
		} else if !readOnly.MatchString(name) {
			writes = append(writes, name)
		} else if !slices.Contains(usefulPermissions, name) {
			excess = append(excess, name)
		}
	}
	if other > 0 {
		writes = append(writes, fmt.Sprintf("%d permission(s) that Keyphoenix cannot recognize", other))
	}
	// An Entra role can allow changes that no Graph permission shows. Keyphoenix
	// needs none, so any role is refused without judging what it allows.
	roles, rolesErr := list[anyItem](ctx, g, v1+"/roleManagement/directory/roleAssignments?$select=id&$filter="+
		strings.ReplaceAll(url.QueryEscape("principalId eq '"+me.ID+"'"), "+", "%20"))
	var ge *graphError
	if rolesErr != nil && !(errors.As(rolesErr, &ge) && ge.Status == http.StatusForbidden) {
		return "", "", rolesErr
	}
	if len(roles) > 0 {
		writes = append(writes, fmt.Sprintf("%d Entra role assignment(s)", len(roles)))
	}
	if len(writes) > 0 {
		slices.Sort(writes)
		return connector.Failed, "Keyphoenix must not be able to change anything. Remove in Entra: " + strings.Join(append(writes, excess...), ", ") + ".", nil
	}
	slices.Sort(excess)
	var notes []string
	if len(excess) > 0 {
		notes = append(notes, "Keyphoenix has more access than it needs. Remove in Entra: "+strings.Join(excess, ", ")+".")
	}
	if rolesErr != nil {
		notes = append(notes, "Keyphoenix could not confirm that it holds no Entra role, which could allow changes. Grant the application permission "+
			rolesPermission+" and admin consent, or check its role assignments in Entra yourself.")
	}
	if len(notes) > 0 {
		return connector.Attention, strings.Join(notes, " "), nil
	}
	return connector.Passed, "Keyphoenix has only read permissions that it can use, and no Entra role.", nil
}

func explainSignIn(err error) string {
	var se *signInError
	if !errors.As(err, &se) {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return "Stopped before Microsoft answered."
		}
		return "Microsoft's sign-in service could not be reached. Check that this server can open HTTPS connections to " + loginHost + "."
	}
	text := map[string]string{
		"AADSTS90002":   "Microsoft found no tenant with this ID. Check the directory (tenant) ID.",
		"AADSTS900023":  "Microsoft found no tenant with this ID. Check the directory (tenant) ID.",
		"AADSTS700016":  "This tenant has no application with this ID. Check the application (client) ID.",
		"AADSTS700027":  "Microsoft does not know this certificate. Upload the certificate from this page to the app registration, then wait a minute and test again.",
		"AADSTS7000222": "Microsoft says the credential has expired. Create a new certificate for this connection.",
		"AADSTS7000112": "The application is turned off in this tenant.",
		"AADSTS7000229": "The application has no service principal in this tenant. Grant admin consent, then test again.",
	}[se.code]
	if text == "" {
		text = "Microsoft refused the sign-in."
	}
	return text + " (" + se.code + ")"
}

func explain(err error, permission string) (connector.CheckOutcome, string) {
	var ge *graphError
	if !errors.As(err, &ge) {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return connector.Failed, "Stopped before Microsoft answered."
		}
		return connector.Failed, err.Error() + "."
	}
	code := fmt.Sprintf(" (%d %s)", ge.Status, ge.Code)
	switch {
	case ge.Code == "Authentication_RequestFromNonPremiumTenantOrB2CTenant":
		return connector.LicenseRequired, "This tenant has no Entra ID P1 or P2 license, which Microsoft requires for this data." + code
	case ge.Status == http.StatusForbidden:
		return connector.MissingPermission, "Grant the application permission " + permission + " and admin consent, then wait a minute and test again." + code
	case ge.Status == http.StatusTooManyRequests:
		return connector.Failed, "Microsoft is limiting requests. Try again in a few minutes." + code
	case ge.Status == http.StatusNotFound:
		return connector.Failed, "Microsoft found nothing at this address. The app registration may be in another tenant." + code
	}
	return connector.Failed, "Microsoft returned an error." + code
}
