package entra

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/connector/microsoft"
)

// The fields a scan asks for. The structures below decode nothing else, so a
// secret's hint or a key is dropped even if Microsoft sends it.
const (
	applicationFields = "id,appId,displayName,createdDateTime,keyCredentials,passwordCredentials"
	principalFields   = "id,appId,displayName,servicePrincipalType,appOwnerOrganizationId,accountEnabled," +
		"preferredSingleSignOnMode,preferredTokenSigningKeyThumbprint,appRoles,keyCredentials,passwordCredentials"
)

// The calls a scan makes, as shown to people.
const (
	callApplications     = "GET /applications"
	callPrincipals       = "GET /servicePrincipals"
	callApplicationOwner = "GET /applications/{id}/owners"
	callPrincipalOwner   = "GET /servicePrincipals/{id}/owners"
	callAssigned         = "GET /servicePrincipals/{id}/appRoleAssignedTo"
	callGrants           = "GET /oauth2PermissionGrants"
)

const (
	// parallel is how many calls run at once. $expand would need fewer calls,
	// but returns at most 20 owners and does not say that it left some out.
	parallel = 8
	// maxFailures ends a scan that keeps failing.
	maxFailures = 100
	chunk       = 100
)

// id is a directory identifier in lower case, or empty if Microsoft sent
// anything else. Some are placed in request addresses.
type id string

func (i *id) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	*i = ""
	if objectID.MatchString(s) {
		*i = id(strings.ToLower(s))
	}
	return nil
}

type keyCredential struct {
	KeyID               id        `json:"keyId"`
	CustomKeyIdentifier string    `json:"customKeyIdentifier"`
	DisplayName         string    `json:"displayName"`
	StartDateTime       time.Time `json:"startDateTime"`
	EndDateTime         time.Time `json:"endDateTime"`
	Type                string    `json:"type"`
	Usage               string    `json:"usage"`
}

// passwordCredential has no place for hint or secretText.
type passwordCredential struct {
	KeyID               id        `json:"keyId"`
	CustomKeyIdentifier string    `json:"customKeyIdentifier"`
	DisplayName         string    `json:"displayName"`
	StartDateTime       time.Time `json:"startDateTime"`
	EndDateTime         time.Time `json:"endDateTime"`
}

type application struct {
	ID                  id                   `json:"id"`
	AppID               id                   `json:"appId"`
	DisplayName         string               `json:"displayName"`
	CreatedDateTime     time.Time            `json:"createdDateTime"`
	KeyCredentials      []keyCredential      `json:"keyCredentials"`
	PasswordCredentials []passwordCredential `json:"passwordCredentials"`
}

type servicePrincipal struct {
	ID                                 id     `json:"id"`
	AppID                              id     `json:"appId"`
	DisplayName                        string `json:"displayName"`
	ServicePrincipalType               string `json:"servicePrincipalType"`
	AppOwnerOrganizationID             id     `json:"appOwnerOrganizationId"`
	AccountEnabled                     *bool  `json:"accountEnabled"`
	PreferredSingleSignOnMode          string `json:"preferredSingleSignOnMode"`
	PreferredTokenSigningKeyThumbprint string `json:"preferredTokenSigningKeyThumbprint"`
	AppRoles                           []struct {
		ID    id     `json:"id"`
		Value string `json:"value"`
	} `json:"appRoles"`
	KeyCredentials      []keyCredential      `json:"keyCredentials"`
	PasswordCredentials []passwordCredential `json:"passwordCredentials"`
}

type owner struct {
	ID          id     `json:"id"`
	DisplayName string `json:"displayName"`
}

type assignment struct {
	AppRoleID            id     `json:"appRoleId"`
	PrincipalID          id     `json:"principalId"`
	PrincipalType        string `json:"principalType"`
	PrincipalDisplayName string `json:"principalDisplayName"`
}

type delegatedGrant struct {
	ClientID    id     `json:"clientId"`
	ResourceID  id     `json:"resourceId"`
	ConsentType string `json:"consentType"`
	Scope       string `json:"scope"`
}

// discovery is one scan. Only the goroutine that called Discover uses it.
type discovery struct {
	g        *graph
	tenant   string
	emit     func(connector.Application) error
	gaps     []connector.Gap
	failures int
}

// Discover implements connector.Discoverer.
func (c *Connector) Discover(ctx context.Context, t connector.Target, emit func(connector.Application) error) ([]connector.Gap, error) {
	g, err := signIn(ctx, c.http, t)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &connector.Failure{Reason: microsoft.Explain(err)}
	}
	g.patient, g.wait = true, c.wait
	d := &discovery{g: g, tenant: strings.ToLower(t.Config["tenant_id"]), emit: emit}
	err = d.run(ctx)
	return d.gaps, err
}

func (d *discovery) run(ctx context.Context) error {
	principals, listErr := d.principals(ctx)
	if listErr != nil {
		if err := d.failed(callPrincipals, "", listErr); err != nil {
			return err
		}
	}
	a, err := d.access(ctx, principals)
	if err != nil {
		return err
	}
	principals = slices.DeleteFunc(principals, func(p servicePrincipal) bool { return a.gone[p.ID] })
	for part := range slices.Chunk(principals, chunk) {
		if err := d.emitPrincipals(ctx, part, a); err != nil {
			return err
		}
	}
	err = d.applications(ctx, principals)
	var stop *stopped
	if errors.As(err, &stop) {
		return stop.error
	}
	if err != nil {
		if len(principals) == 0 && listErr != nil && ctx.Err() == nil {
			_, reason := explain(err, "Application.Read.All")
			return &connector.Failure{Reason: "Keyphoenix could not list any application. " + reason}
		}
		return d.failed(callApplications, "", err)
	}
	return nil
}

// failed records something that could not be read. It returns an error if the
// scan should end.
func (d *discovery) failed(call string, object id, err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errCrash) {
		return err
	}
	_, reason := explain(err, "Application.Read.All")
	d.gap(call, object, reason)
	if d.failures++; d.failures >= maxFailures {
		return &connector.Failure{Reason: fmt.Sprintf("Keyphoenix stopped after %d requests to Microsoft failed. The last one: %s", d.failures, reason)}
	}
	return nil
}

func (d *discovery) gap(call string, object id, reason string) {
	if object != "" {
		reason = "Object " + string(object) + ": " + reason
	}
	d.gaps = append(d.gaps, connector.Gap{Call: call, Reason: reason})
}

// errGone means that a record was deleted after it was listed. That is no gap:
// anyone who may register applications could otherwise keep every scan partial
// by creating and deleting them.
var errGone = errors.New("the record was deleted during the scan")

// orGone looks again at a record whose details were not found. Only a second
// "not found", for the record itself, counts as deleted.
func (d *discovery) orGone(ctx context.Context, collection string, object id, err error) error {
	if !notFound(err) {
		return err
	}
	again := d.g.get(ctx, v1+"/"+collection+"/"+string(object)+"?$select=id", &anyItem{})
	if notFound(again) {
		return errGone
	} else if again != nil {
		return again
	}
	return err
}

func notFound(err error) bool {
	var ge *graphError
	return errors.As(err, &ge) && ge.Status == http.StatusNotFound
}

const unusableID = "Microsoft sent a record without a usable identifier, so Keyphoenix left it out."

// principals lists every service principal once. With an error, it returns
// those it had read.
func (d *discovery) principals(ctx context.Context) (all []servicePrincipal, err error) {
	seen := map[id]bool{}
	err = pages(ctx, d.g, v1+"/servicePrincipals?$select="+principalFields, func(page []servicePrincipal) error {
		for _, p := range page {
			if p.ID == "" {
				d.gap(callPrincipals, "", unusableID)
			} else if !seen[p.ID] { // a list that changes while it is read can repeat a record
				seen[p.ID] = true
				all = append(all, p)
			}
		}
		return nil
	})
	return all, err
}

func (d *discovery) emitPrincipals(ctx context.Context, part []servicePrincipal, a *access) error {
	owners, err := each(ctx, part, func(ctx context.Context, p servicePrincipal) ([]owner, error) {
		o, err := list[owner](ctx, d.g, v1+"/servicePrincipals/"+string(p.ID)+"/owners?$select=id,displayName")
		return o, d.orGone(ctx, "servicePrincipals", p.ID, err)
	})
	if err != nil {
		return err
	}
	for i, p := range part {
		if owners[i].err == errGone {
			continue
		}
		out := connector.Application{Kind: "service_principal", ExternalID: string(p.ID), AppID: string(p.AppID), DisplayName: p.DisplayName,
			ManagedByVendor: p.AppOwnerOrganizationID != "" && string(p.AppOwnerOrganizationID) != d.tenant,
			SourceCall:      callPrincipals, Attributes: map[string]string{}, Dependencies: a.dependencies(p.ID)}
		set := func(key, value string) {
			if value != "" {
				out.Attributes[key] = value
			}
		}
		set("service_principal_type", p.ServicePrincipalType)
		set("sign_on_mode", p.PreferredSingleSignOnMode)
		if p.AccountEnabled != nil {
			set("enabled", fmt.Sprint(*p.AccountEnabled))
		}
		a.describe(p.ID, set)
		if p.ServicePrincipalType == "ManagedIdentity" {
			// Azure replaces these certificates itself, and nobody else can.
			set("credentials_managed_by", "Azure")
			p.KeyCredentials = nil
		}
		d.credentials(&out, p.KeyCredentials, p.PasswordCredentials, p.PreferredTokenSigningKeyThumbprint)
		if err := d.owners(&out, callPrincipalOwner, p.ID, owners[i]); err != nil {
			return err
		}
		if err := d.emit(out); err != nil {
			return err
		}
	}
	return nil
}

// stopped marks an error that ends the scan, as opposed to a page that failed.
type stopped struct{ error }

func (d *discovery) applications(ctx context.Context, principals []servicePrincipal) error {
	byAppID := map[id]servicePrincipal{}
	for _, p := range principals {
		if p.AppID != "" && p.ServicePrincipalType != "Legacy" { // a legacy one's appId names no app registration
			byAppID[p.AppID] = p
		}
	}
	seen := map[id]bool{}
	return pages(ctx, d.g, v1+"/applications?$select="+applicationFields, func(page []application) error {
		var fresh []application
		for _, a := range page {
			if a.ID == "" {
				d.gap(callApplications, "", unusableID)
			} else if !seen[a.ID] {
				seen[a.ID] = true
				fresh = append(fresh, a)
			}
		}
		if err := d.emitApplications(ctx, fresh, byAppID); err != nil {
			return &stopped{err}
		}
		return nil
	})
}

func (d *discovery) emitApplications(ctx context.Context, part []application, byAppID map[id]servicePrincipal) error {
	owners, err := each(ctx, part, func(ctx context.Context, a application) ([]owner, error) {
		o, err := list[owner](ctx, d.g, v1+"/applications/"+string(a.ID)+"/owners?$select=id,displayName")
		return o, d.orGone(ctx, "applications", a.ID, err)
	})
	if err != nil {
		return err
	}
	for i, a := range part {
		if owners[i].err == errGone {
			continue
		}
		out := connector.Application{Kind: "app_registration", ExternalID: string(a.ID), AppID: string(a.AppID), DisplayName: a.DisplayName,
			SourceCall: callApplications, Attributes: map[string]string{}}
		if !a.CreatedDateTime.IsZero() {
			out.Attributes["created_at"] = a.CreatedDateTime.UTC().Format(time.RFC3339)
		}
		if p, ok := byAppID[a.AppID]; ok && a.AppID != "" {
			out.Dependencies = []connector.Dependency{{Kind: "service_principal", Name: nameOr(p.DisplayName, p.ID), TargetID: string(p.ID),
				Evidence: "It has the same application ID, so it signs in with this app registration's credentials (" + callPrincipals + ")."}}
		}
		d.credentials(&out, a.KeyCredentials, a.PasswordCredentials, "")
		if err := d.owners(&out, callApplicationOwner, a.ID, owners[i]); err != nil {
			return err
		}
		if err := d.emit(out); err != nil {
			return err
		}
	}
	return nil
}

func (d *discovery) owners(out *connector.Application, call string, object id, r result[[]owner]) error {
	if r.err != nil {
		return d.failed(call, object, r.err)
	}
	seen := map[id]bool{}
	for _, o := range r.value {
		if o.ID == "" {
			d.gap(call, object, unusableID)
		} else if !seen[o.ID] {
			seen[o.ID] = true
			out.Owners = append(out.Owners, connector.Owner{ExternalID: string(o.ID), DisplayName: o.DisplayName, SourceCall: call})
		}
	}
	return nil
}

// credentials adds an application's credentials. Entra gives each one a keyId.
// If it is absent, or used twice, the record gets an identifier made from its
// other details: it must neither be hidden nor hold up the whole scan.
func (d *discovery) credentials(out *connector.Application, keys []keyCredential, passwords []passwordCredential, preferred string) {
	found := classify(keys, passwords, out.Kind == "service_principal", preferred)
	slices.SortStableFunc(found, func(a, b connector.Credential) int { return a.ExpiresAt.Compare(b.ExpiresAt) })
	seen := map[string]bool{}
	for _, c := range found {
		c.SourceCall = out.SourceCall
		if c.ExternalID == "" || seen[string(c.Kind)+c.ExternalID] {
			sum := sha256.Sum256(fmt.Appendf(nil, "%q %q %d %d", c.DisplayName, c.Thumbprint, c.ValidFrom.UnixNano(), c.ExpiresAt.UnixNano()))
			c.ExternalID = strings.TrimPrefix(c.ExternalID+"/"+hex.EncodeToString(sum[:8]), "/")
		}
		if key := string(c.Kind) + c.ExternalID; !seen[key] { // otherwise it is the same in every detail
			seen[key] = true
			out.Credentials = append(out.Credentials, c)
		}
	}
}

// classify turns Entra's lists into credentials. A SAML signing certificate
// appears three times: as a key that signs, a key that verifies, and the
// password of its key file. It becomes one credential. Whatever does not
// clearly belong to such a set is reported on its own: an extra record is
// better than a hidden one. Only service principals sign SAML.
func classify(keys []keyCredential, passwords []passwordCredential, saml bool, preferred string) (out []connector.Credential) {
	usedKey, usedPassword := make([]bool, len(keys)), make([]bool, len(passwords))
	add := func(kind connector.CredentialKind, key keyCredential) {
		out = append(out, connector.Credential{Kind: kind, ExternalID: string(key.KeyID), DisplayName: key.DisplayName,
			Thumbprint: thumbprint(key.CustomKeyIdentifier), ValidFrom: key.StartDateTime, ExpiresAt: key.EndDateTime})
	}
	for i, k := range keys {
		if !saml || k.Usage != "Sign" || k.Type == "Symmetric" {
			continue
		}
		usedKey[i] = true
		shown := k
		for j, v := range keys {
			if !usedKey[j] && v.Usage == "Verify" && v.Type != "Symmetric" && k.CustomKeyIdentifier != "" &&
				v.CustomKeyIdentifier == k.CustomKeyIdentifier && near(v.EndDateTime, k.EndDateTime) {
				usedKey[j], shown = true, v // Microsoft names the certificate by this entry's keyId
				break
			}
		}
		for j, p := range passwords {
			if !usedPassword[j] && p.KeyID != "" && p.KeyID == k.KeyID && p.CustomKeyIdentifier != "" && p.CustomKeyIdentifier == k.CustomKeyIdentifier {
				usedPassword[j] = true
				break
			}
		}
		add(connector.SAMLCertificate, shown)
	}
	markSigning(out, preferred)
	for i, k := range keys {
		if usedKey[i] {
			continue
		}
		if k.Type == "Symmetric" {
			add(connector.ClientSecret, k)
			out[len(out)-1].Thumbprint = "" // a shared key has none
		} else {
			add(connector.Certificate, k)
		}
	}
	for i, p := range passwords {
		if !usedPassword[i] {
			out = append(out, connector.Credential{Kind: connector.ClientSecret, ExternalID: string(p.KeyID), DisplayName: p.DisplayName,
				ValidFrom: p.StartDateTime, ExpiresAt: p.EndDateTime})
		}
	}
	return out
}

// near allows for the two halves of a certificate being saved a moment apart.
func near(a, b time.Time) bool { return a.Sub(b).Abs() < time.Minute }

// markSigning says which certificate signs now. Entra names it by thumbprint.
// If it names none, or one that is not listed, that stays unknown.
func markSigning(certificates []connector.Credential, preferred string) {
	is := func(c connector.Credential) bool {
		return c.Thumbprint != "" && strings.EqualFold(c.Thumbprint, strings.TrimSpace(preferred))
	}
	if !slices.ContainsFunc(certificates, is) {
		return
	}
	for i := range certificates {
		if certificates[i].Thumbprint != "" {
			signs := is(certificates[i])
			certificates[i].Signing = &signs
		}
	}
}

// thumbprint reads a certificate's SHA-1 thumbprint from customKeyIdentifier,
// which holds it as 20 bytes or as 40 hexadecimal characters unless someone
// chose another value. Then it is unknown.
func thumbprint(customKeyIdentifier string) string {
	b, err := base64.StdEncoding.DecodeString(customKeyIdentifier)
	if err != nil {
		return ""
	}
	if len(b) == 40 {
		if b, err = hex.DecodeString(string(b)); err != nil {
			return ""
		}
	}
	if len(b) != 20 {
		return ""
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

func nameOr(name string, object id) string {
	if strings.TrimSpace(name) == "" {
		return string(object)
	}
	return name
}

// access is who was granted what in the tenant.
type access struct {
	principals map[id]servicePrincipal
	links      map[id]map[id]*link // resource, then whoever may use it
	people     map[id]int          // resource, then how many people are assigned
	held       map[id]*held        // what each application may do
	gone       map[id]bool         // deleted during the scan
	// These are false if part of the answer is missing.
	assignmentsKnown, delegatedKnown bool
}

type link struct {
	kind, name string
	roles      map[string]bool
	scopes     map[string]bool // whether for everyone
}

type held struct{ application, delegated []permission }

// permission is ordered by rank and text. Text is cut when it is stored, so what
// matters most comes first, and never what an unknown application calls itself.
type permission struct {
	rank int
	text string
}

// permissionName is the form of a permission's name. Whoever registers an
// application chooses the names of its permissions.
var permissionName = regexp.MustCompile(`^[A-Za-z0-9_./:-]{1,120}$`)

func usable(name string) bool { return permissionName.MatchString(name) && !looksSecret(name) }

// looksSecret finds text that would be redacted when it is saved. One such name
// in a list would take the whole list with it, and so hide the other entries.
// The full stop covers what may follow the text.
func looksSecret(s string) bool { return audit.Redact(s+".") != s+"." }

// plain removes the punctuation that separates the entries of a list, so that a
// name cannot pass for further entries.
func plain(name string) string {
	return strings.Join(strings.FieldsFunc(name, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("-_.", r)
	}), " ")
}

// access reads every grant from the side of the application it gives access to.
// That shows both what an application may do and what relies on it.
func (d *discovery) access(ctx context.Context, principals []servicePrincipal) (*access, error) {
	a := &access{principals: map[id]servicePrincipal{}, links: map[id]map[id]*link{}, people: map[id]int{}, gone: map[id]bool{}, assignmentsKnown: len(d.gaps) == 0}
	for _, p := range principals {
		a.principals[p.ID] = p
	}
	type assigned struct {
		links  map[id]*link
		people int
	}
	for part := range slices.Chunk(principals, chunk) {
		results, err := each(ctx, part, func(ctx context.Context, p servicePrincipal) (assigned, error) {
			roles := map[id]string{"00000000-0000-0000-0000-000000000000": "default access"}
			for _, r := range p.AppRoles {
				if usable(r.Value) {
					roles[r.ID] = r.Value
				}
			}
			out := assigned{links: map[id]*link{}}
			people := map[id]bool{}
			err := pages(ctx, d.g, v1+"/servicePrincipals/"+string(p.ID)+"/appRoleAssignedTo", func(page []assignment) error {
				for _, x := range page {
					if x.PrincipalType == "User" {
						people[x.PrincipalID] = true // only counted: who they are is not needed
						continue
					}
					l := out.links[x.PrincipalID]
					if l == nil {
						kind := "other"
						if x.PrincipalType == "ServicePrincipal" {
							kind = "service_principal"
						}
						l = &link{kind: kind, name: x.PrincipalDisplayName, roles: map[string]bool{}, scopes: map[string]bool{}}
						out.links[x.PrincipalID] = l
					}
					role := roles[x.AppRoleID]
					if role == "" {
						role = "a permission without a usable name"
					}
					l.roles[role] = true
				}
				return nil
			})
			out.people = len(people)
			return out, d.orGone(ctx, "servicePrincipals", p.ID, err)
		})
		if err != nil {
			return nil, err
		}
		for i, p := range part {
			if results[i].err == errGone {
				a.gone[p.ID] = true
				continue
			}
			if results[i].err != nil {
				a.assignmentsKnown = false
				if err := d.failed(callAssigned, p.ID, results[i].err); err != nil {
					return nil, err
				}
			}
			if _, unusable := results[i].value.links[""]; unusable {
				a.assignmentsKnown = false
				delete(results[i].value.links, "")
				d.gap(callAssigned, p.ID, unusableID)
			}
			a.links[p.ID], a.people[p.ID] = results[i].value.links, results[i].value.people
		}
	}
	if err := d.delegated(ctx, a); err != nil {
		return nil, err
	}
	a.held = a.byHolder()
	return a, nil
}

// delegated adds what applications may do on behalf of people. It needs an
// optional permission, so without that it stays unknown and is not a gap.
func (d *discovery) delegated(ctx context.Context, a *access) error {
	err := pages(ctx, d.g, v1+"/oauth2PermissionGrants", func(page []delegatedGrant) error {
		for _, x := range page {
			client, known := a.principals[x.ClientID]
			if _, ok := a.principals[x.ResourceID]; !ok || !known {
				continue // granted to or by something that was removed meanwhile
			}
			if a.links[x.ResourceID] == nil {
				a.links[x.ResourceID] = map[id]*link{}
			}
			l := a.links[x.ResourceID][x.ClientID]
			if l == nil {
				l = &link{kind: "service_principal", name: client.DisplayName, roles: map[string]bool{}, scopes: map[string]bool{}}
				a.links[x.ResourceID][x.ClientID] = l
			}
			for _, s := range strings.Fields(x.Scope) {
				if !usable(s) {
					s = "a permission without a usable name"
				}
				l.scopes[s] = l.scopes[s] || x.ConsentType == "AllPrincipals"
			}
		}
		return nil
	})
	var ge *graphError
	if errors.As(err, &ge) && ge.Status == http.StatusForbidden {
		return nil
	}
	if err != nil {
		return d.failed(callGrants, "", err)
	}
	a.delegatedKnown = true
	return nil
}

// byHolder turns the links around: from who may use a resource to what each
// application may do.
func (a *access) byHolder() map[id]*held {
	out := map[id]*held{}
	for resource, links := range a.links {
		r := a.principals[resource]
		graph := r.AppID == graphApp
		// Anyone can call an application "Microsoft Graph", so others show their ID.
		label := plain(r.DisplayName) + " [" + string(r.AppID) + "]"
		if graph {
			label = "Microsoft Graph"
		} else if looksSecret(label) {
			label = "[" + string(r.AppID) + "]"
		}
		add := func(list []permission, name, text string) []permission {
			rank := 2
			if graph && readOnly.MatchString(name) {
				rank = 1
			} else if graph {
				rank = 0
			}
			return append(list, permission{rank, label + ": " + text})
		}
		for who, l := range links {
			if l.kind != "service_principal" {
				continue
			}
			h := out[who]
			if h == nil {
				h = &held{}
				out[who] = h
			}
			for name := range l.roles {
				h.application = add(h.application, name, name)
			}
			for name, everyone := range l.scopes {
				h.delegated = add(h.delegated, name, scopeText(name, everyone))
			}
		}
	}
	return out
}

// describe adds what an application may do. Without a complete answer it adds
// nothing, which means unknown.
func (a *access) describe(who id, set func(key, value string)) {
	h := a.held[who]
	if h == nil {
		h = &held{}
	}
	text := func(key string, list []permission) {
		slices.SortFunc(list, func(x, y permission) int { return cmp.Or(cmp.Compare(x.rank, y.rank), strings.Compare(x.text, y.text)) })
		names := make([]string, len(list))
		for i, p := range list {
			names[i] = p.text
		}
		if len(names) == 0 {
			names = []string{"none"}
		}
		set(key, strings.Join(names, ", "))
		set(key+"_count", fmt.Sprint(len(list)))
	}
	if a.assignmentsKnown {
		text("application_permissions", h.application)
	}
	if a.delegatedKnown {
		text("delegated_permissions", h.delegated)
	}
}

func scopeText(name string, everyone bool) string {
	if everyone {
		return name + " (for everyone)"
	}
	return name + " (for some people)"
}

func scopeTexts(scopes map[string]bool) (out []string) {
	for s, everyone := range scopes {
		out = append(out, scopeText(s, everyone))
	}
	slices.Sort(out)
	return out
}

// dependencies lists what was granted access to an application.
func (a *access) dependencies(resource id) (out []connector.Dependency) {
	for who, l := range a.links[resource] {
		if who == resource {
			continue
		}
		var evidence []string
		if len(l.roles) > 0 {
			roles := make([]string, 0, len(l.roles))
			for r := range l.roles {
				roles = append(roles, r)
			}
			slices.Sort(roles)
			evidence = append(evidence, "Was granted access to this application ("+callAssigned+"): "+strings.Join(roles, ", ")+".")
		}
		if len(l.scopes) > 0 {
			evidence = append(evidence, "May use this application on behalf of people ("+callGrants+"): "+strings.Join(scopeTexts(l.scopes), ", ")+".")
		}
		if len(evidence) > 0 {
			out = append(out, connector.Dependency{Kind: l.kind, Name: nameOr(l.name, who), TargetID: string(who), Evidence: strings.Join(evidence, " ")})
		}
	}
	if n := a.people[resource]; n > 0 {
		out = append(out, connector.Dependency{Kind: "other", Name: fmt.Sprintf("People assigned directly: %d", n), TargetID: "assigned-people",
			Evidence: "They were given access to this application one by one (" + callAssigned + "). Keyphoenix does not keep who they are."})
	}
	slices.SortFunc(out, func(x, y connector.Dependency) int { return strings.Compare(x.Kind+x.TargetID, y.Kind+y.TargetID) })
	return out
}

type result[T any] struct {
	value T
	err   error
}

// errCrash hides the cause, which may contain provider data.
var errCrash = errors.New("the connector crashed")

// each runs do for every item, several at a time, and keeps the order. A crash
// or the end of ctx stops it; any other error belongs to its item.
func each[T, R any](ctx context.Context, items []T, do func(context.Context, T) (R, error)) ([]result[R], error) {
	out := make([]result[R], len(items))
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(parallel, len(items)) {
		wg.Go(func() {
			for i := range next {
				func() {
					// The runner cannot catch a crash in this goroutine.
					defer func() {
						if recover() != nil {
							out[i].err = errCrash
						}
					}()
					out[i].value, out[i].err = do(ctx, items[i])
				}()
			}
		})
	}
	for i := range items {
		next <- i
	}
	close(next)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, r := range out {
		if r.err == errCrash {
			return nil, errCrash
		}
	}
	return out, nil
}
