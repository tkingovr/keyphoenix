package keyvault

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// vault is what Azure Resource Manager says about a vault. Its access policies
// are read only to find Keyphoenix's own.
type vault struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Location   string `json:"location"`
	Properties struct {
		URI           string `json:"vaultUri"`
		RBAC          bool   `json:"enableRbacAuthorization"` // null means false
		PublicNetwork string `json:"publicNetworkAccess"`
		Policies      []struct {
			ObjectID    string `json:"objectId"`
			Permissions struct {
				Keys         []string `json:"keys"`
				Secrets      []string `json:"secrets"`
				Certificates []string `json:"certificates"`
				Storage      []string `json:"storage"`
			} `json:"permissions"`
		} `json:"accessPolicies"`
	} `json:"properties"`

	group string // the resource group, from ID
}

var (
	vaultID   = regexp.MustCompile(`(?i)^/subscriptions/([0-9a-f-]{36})/resourceGroups/([\p{L}\p{N}_.()-]{0,89}[\p{L}\p{N}_()-])/providers/Microsoft\.KeyVault/vaults/([0-9a-z-]{3,24})$`)
	vaultName = regexp.MustCompile(`^[a-z][0-9a-z-]{1,22}[0-9a-z]$`)
)

// usable checks a vault's identifiers and brings its name into one form. Its
// host is made from the name: the address that Azure states must match it, and
// is never used itself.
func (v *vault) usable(subscription string) bool {
	parts := vaultID.FindStringSubmatch(v.ID)
	v.Name = strings.ToLower(v.Name)
	if parts == nil || !strings.EqualFold(parts[1], subscription) || strings.ToLower(parts[3]) != v.Name || !vaultName.MatchString(v.Name) {
		return false
	}
	v.group = parts[2]
	return true
}

func (v *vault) host() string { return v.Name + vaultSuffix }

// unreachable says why a vault cannot be read from the public internet, or returns "" if it can.
func (v *vault) unreachable() string {
	if uri := strings.TrimSuffix(strings.ToLower(v.Properties.URI), "/"); uri != "https://"+v.host() {
		return "Its address is not under " + strings.TrimPrefix(vaultSuffix, ".") + ", and Keyphoenix supports no other cloud."
	}
	if strings.EqualFold(v.Properties.PublicNetwork, "disabled") {
		return "It takes requests only from a private network, which Keyphoenix cannot use."
	}
	return ""
}

func (v *vault) path(subscription string) string {
	return "https://" + armHost + "/subscriptions/" + subscription + "/resourceGroups/" + url.PathEscape(v.group) + "/providers/Microsoft.KeyVault/vaults/" + v.Name
}

// harmless actions change nothing in a vault. They come with Microsoft's role
// Key Vault Reader.
var harmless = []string{"microsoft.insights/alertrules/*", "microsoft.support/*"}

const readMetadata = "microsoft.keyvault/vaults/secrets/readmetadata/action"

// excess lists what Keyphoenix may do at a vault beyond reading names and dates.
// problem says why that could not be judged. Either is a reason not to read the
// vault: then a mistake in Azure cannot turn Keyphoenix into a way to its secrets.
//
// Exceptions that a role makes (notActions) are ignored, because another role
// can grant the same action. That can only refuse too much.
func (v *vault) excess(ctx context.Context, arm *site, subscription string) (excess []string, problem string, err error) {
	granted, err := list[struct {
		Actions     []string `json:"actions"`
		DataActions []string `json:"dataActions"`
	}](ctx, arm, v.path(subscription)+"/providers/Microsoft.Authorization/permissions?api-version="+authorizationVersion)
	if err != nil {
		return nil, "", err
	}
	add := func(what string) {
		if !actionForm.MatchString(what) {
			what = "a permission that Keyphoenix cannot recognize"
		}
		if !slices.Contains(excess, what) {
			excess = append(excess, what)
		}
	}
	sees := false
	for _, g := range granted {
		for _, a := range g.Actions {
			if l := strings.ToLower(a); !strings.HasSuffix(l, "/read") && !slices.Contains(harmless, l) {
				add(a)
			}
		}
		for _, a := range g.DataActions {
			l := strings.ToLower(a)
			if l != readMetadata && !(strings.HasPrefix(l, "microsoft.keyvault/") && strings.HasSuffix(l, "/read")) {
				add(a)
			}
			sees = sees || strings.HasPrefix(l, "microsoft.keyvault/")
		}
	}
	if v.Properties.RBAC && !sees {
		problem = "Keyphoenix's role there does not show what the vault holds. Assign the role " + reader + " to its application."
	}
	if !v.Properties.RBAC {
		self, err := arm.self(ctx)
		if err != nil {
			return nil, "", err
		}
		found := false
		for _, p := range v.Properties.Policies {
			if self == "" || !strings.EqualFold(p.ObjectID, self) {
				continue
			}
			found = true
			for of, may := range map[string][]string{"keys": p.Permissions.Keys, "secrets": p.Permissions.Secrets,
				"certificates": p.Permissions.Certificates, "storage": p.Permissions.Storage} {
				for _, m := range may {
					if !strings.EqualFold(m, "list") {
						add(fmt.Sprintf("%s/%s", of, strings.ToLower(m)))
					}
				}
			}
		}
		if !found {
			problem = "It uses access policies and has none for Keyphoenix. Add one for Keyphoenix's application that allows only List, for keys, secrets and certificates."
		}
	}
	slices.Sort(excess)
	return excess, problem, nil
}

// actionForm is the form of an Azure action such as Microsoft.KeyVault/vaults/*/read.
var actionForm = regexp.MustCompile(`^[A-Za-z0-9.*/_-]{1,200}$`)

// some shortens a list for people.
func some(items []string) string {
	if len(items) > 5 {
		return strings.Join(items[:5], ", ") + fmt.Sprintf(" and %d more", len(items)-5)
	}
	return strings.Join(items, ", ")
}
