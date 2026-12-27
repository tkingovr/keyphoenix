package keyvault

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/connector/microsoft"
)

const (
	// Azure stops serving earlier versions for vaults on February 27, 2027.
	vaultsVersion        = "2026-02-01"
	authorizationVersion = "2022-04-01"
	contentsVersion      = "2025-07-01"
)

// The calls a scan makes, as shown to people.
const (
	callVaults      = "GET /subscriptions/{id}/providers/Microsoft.KeyVault/vaults"
	callPermissions = "GET {vault}/providers/Microsoft.Authorization/permissions"
)

// maxFailures ends a scan when so many requests in a row fail. A refusal does
// not count: it concerns one vault, and comes at once.
const maxFailures = 100

// collection is one of the three lists in a vault. Certificates come first,
// because each also appears in the other two.
type collection struct {
	path string
	kind connector.CredentialKind
	name string // for people
}

var collections = []collection{
	{"certificates", connector.Certificate, "certificates"},
	{"secrets", connector.StoredSecret, "secrets"},
	{"keys", connector.Key, "keys"},
}

func (c collection) call() string { return "GET {vault}/" + c.path }

func (c collection) address(v *vault) string {
	return "https://" + v.host() + "/" + c.path + "?api-version=" + contentsVersion
}

// item is an entry in any of the lists. Azure sends no secret values in them.
// Tags and the content type are left out too, because people write notes there.
type item struct {
	ID         string `json:"id"`
	KeyID      string `json:"kid"` // keys have this instead of id
	Thumbprint string `json:"x5t"`
	Managed    bool   `json:"managed"`
	Attributes struct {
		Enabled   *bool `json:"enabled"`
		NotBefore int64 `json:"nbf"`
		Expires   int64 `json:"exp"`
		Created   int64 `json:"created"`
	} `json:"attributes"`
}

var objectName = regexp.MustCompile(`^[0-9A-Za-z-]{1,127}$`)

// name returns the name in an item's identifier, or "" if it belongs elsewhere.
func (i item) name(v *vault, c collection) string {
	id := i.ID
	if id == "" {
		id = i.KeyID
	}
	u, err := url.Parse(id)
	if err != nil || !strings.EqualFold(u.Hostname(), v.host()) {
		return ""
	}
	name, ok := strings.CutPrefix(u.Path, "/"+c.path+"/")
	if !ok || !objectName.MatchString(name) {
		return ""
	}
	return name
}

// moment reads a time in seconds. Zero means unknown, and so does nonsense.
func moment(seconds int64) time.Time {
	if seconds <= 0 || seconds > 253402300799 { // the end of the year 9999
		return time.Time{}
	}
	return time.Unix(seconds, 0).UTC()
}

type discovery struct {
	arm          *site
	subscription string
	gaps         []connector.Gap
	failures     int
}

// Discover implements connector.Discoverer. It makes one request at a time.
func (c *Connector) Discover(ctx context.Context, t connector.Target, emit func(connector.Application) error) ([]connector.Gap, error) {
	s, err := c.signIn(ctx, t)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &connector.Failure{Reason: microsoft.Explain(err)}
	}
	s.patient = true
	d := &discovery{arm: s.at(armHost), subscription: t.Config["subscription_id"]}
	err = d.run(ctx, emit)
	return d.gaps, err
}

func vaultsAddress(subscription string) string {
	return "https://" + armHost + "/subscriptions/" + subscription + "/providers/Microsoft.KeyVault/vaults?api-version=" + vaultsVersion
}

func (d *discovery) run(ctx context.Context, emit func(connector.Application) error) error {
	vaults, listErr := list[vault](ctx, d.arm, vaultsAddress(d.subscription))
	if listErr != nil {
		if stopped(listErr) {
			return listErr
		}
		if len(vaults) == 0 {
			_, reason := explain(listErr)
			return &connector.Failure{Reason: "Keyphoenix could not list any vault. " + reason}
		}
		if err := d.failed(callVaults, "", listErr); err != nil {
			return err
		}
	}
	seen := map[string]bool{}
	for _, v := range vaults {
		if !v.usable(d.subscription) {
			d.gap(callVaults, "", "Azure sent a vault without a usable identifier, so Keyphoenix left it out.")
			continue
		}
		if seen[v.Name] { // a list that changes while it is read can repeat a record
			continue
		}
		seen[v.Name] = true
		out, err := d.vault(ctx, &v)
		if errors.Is(err, errGone) {
			continue
		}
		if err != nil {
			return err
		}
		if err := emit(out); err != nil {
			return err
		}
	}
	return nil
}

// errGone means that a vault was deleted after it was listed. That is no gap: it
// is what the scan would have found a moment later.
var errGone = errors.New("the vault was deleted during the scan")

func (d *discovery) gap(call, vault, reason string) {
	if vault != "" {
		reason = "Vault " + vault + ": " + reason
	}
	d.gaps = append(d.gaps, connector.Gap{Call: call, Reason: reason})
}

// failed records something that could not be read. It returns an error if the
// scan should end.
func (d *discovery) failed(call, vault string, err error) error {
	if stopped(err) {
		return err
	}
	_, reason := explain(err)
	d.gap(call, vault, reason)
	var ae *apiError
	if errors.As(err, &ae) && ae.Status == http.StatusForbidden {
		return nil
	}
	if d.failures++; d.failures >= maxFailures {
		return &connector.Failure{Reason: fmt.Sprintf("Keyphoenix stopped after %d requests to Azure in a row failed. The last one: %s", d.failures, reason)}
	}
	return nil
}

// failedAt is failed for a vault that may have been deleted in the meantime.
func (d *discovery) failedAt(ctx context.Context, call string, v *vault, err error) error {
	if !stopped(err) {
		var ae *apiError
		again := d.arm.get(ctx, v.path(d.subscription)+"?api-version="+vaultsVersion, &struct{}{})
		if errors.As(again, &ae) && ae.Status == http.StatusNotFound {
			return errGone
		}
	}
	return d.failed(call, v.Name, err)
}

// vault reads what one vault holds. A vault that must not or cannot be read is
// still listed, with a gap that says why.
func (d *discovery) vault(ctx context.Context, v *vault) (connector.Application, error) {
	access := "Access policies"
	if v.Properties.RBAC {
		access = "Azure roles"
	}
	out := connector.Application{Kind: "vault", ExternalID: v.host(), DisplayName: v.Name, SourceCall: callVaults,
		Attributes: map[string]string{"resource_group": v.group, "access_model": access}}
	if v.Location != "" {
		out.Attributes["location"] = v.Location
	}

	if why := v.unreachable(); why != "" {
		d.gap(callVaults, v.Name, why)
		return out, nil
	}
	excess, problem, err := v.excess(ctx, d.arm, d.subscription)
	if err != nil {
		return out, d.failedAt(ctx, callPermissions, v, err)
	}
	if len(excess) > 0 {
		problem = "Not read, because Keyphoenix has more access than it may have there: " + some(excess) + ". Remove it in Azure."
	}
	if problem != "" {
		d.gap(callPermissions, v.Name, problem)
		return out, nil
	}

	contents := d.arm.at(v.host())
	// Certificates seen, or nil if their list could not be read in full.
	certificates := map[string]bool{}
	for _, c := range collections {
		items, err := list[item](ctx, contents, c.address(v))
		if err != nil {
			if err := d.failedAt(ctx, c.call(), v, err); err != nil {
				return out, err
			}
		}
		if err == nil {
			d.failures = 0
		}
		for _, i := range items {
			d.add(&out, v, c, i, certificates)
		}
		if err != nil && c.kind == connector.Certificate {
			certificates = nil
		}
		if err != nil && !onlyThis(err) {
			break // the others would fail in the same way
		}
	}
	return out, nil
}

// onlyThis reports whether a refusal concerns one list and not the whole vault.
func onlyThis(err error) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.Status == http.StatusForbidden && !network(ae)
}

func (d *discovery) add(out *connector.Application, v *vault, c collection, i item, certificates map[string]bool) {
	name := i.name(v, c)
	if name == "" {
		d.gap(c.call(), v.Name, "Azure sent a record without a usable identifier, so Keyphoenix left it out.")
		return
	}
	id := strings.ToLower(name) // Azure does not tell upper from lower case
	if c.kind == connector.Certificate {
		certificates[id] = true
	} else if i.Managed && (certificates == nil || certificates[id]) {
		// The same certificate, seen as a secret or a key. If certificates could
		// not be read, it probably is one: listing it now would make it look
		// deleted once they can be read.
		return
	}
	cred := connector.Credential{Kind: c.kind, ExternalID: c.path + "/" + id, DisplayName: name, SourceCall: c.call(),
		ValidFrom: moment(i.Attributes.NotBefore), ExpiresAt: moment(i.Attributes.Expires)}
	if cred.ValidFrom.IsZero() {
		cred.ValidFrom = moment(i.Attributes.Created)
	}
	if i.Attributes.Enabled != nil && !*i.Attributes.Enabled {
		cred.DisplayName += " (turned off)"
	}
	if c.kind == connector.Certificate {
		if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(i.Thumbprint, "=")); err == nil && len(b) == 20 {
			cred.Thumbprint = strings.ToUpper(hex.EncodeToString(b))
		}
	}
	if !slices.ContainsFunc(out.Credentials, func(o connector.Credential) bool { return o.ExternalID == cred.ExternalID }) {
		out.Credentials = append(out.Credentials, cred)
	}
}
