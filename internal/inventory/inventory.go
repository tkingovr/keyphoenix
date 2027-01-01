// Package inventory reads the credentials that scans saved: it searches,
// filters, sorts and exports them, and judges their risk by fixed rules.
package inventory

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/auth"
	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/store"
)

// Credential is one inventory record. A nil field is unknown.
type Credential struct {
	ID         string                   `json:"id"`
	Kind       connector.CredentialKind `json:"kind"`
	ExternalID string                   `json:"external_id"`
	Name       *string                  `json:"name"`
	Thumbprint *string                  `json:"thumbprint"`
	// ValidFrom is not always when the credential was created. Key Vault's
	// creation date stands in where a secret has no start date.
	ValidFrom      *time.Time    `json:"valid_from"`
	ExpiresAt      *time.Time    `json:"expires_at"`
	Signing        *bool         `json:"signing"`
	Environment    *string       `json:"environment"`
	Application    Application   `json:"application"`
	Provider       Provider      `json:"provider"`
	Owners         []Owner       `json:"owners"`
	Dependencies   []Dependency  `json:"dependencies"`
	Risk           *Risk         `json:"risk"` // nil if missing
	RenewalStatus  RenewalStatus `json:"renewal_status"`
	RenewalMethods []Method      `json:"renewal_methods"`
	SourceCall     string        `json:"source_call"`
	FirstSeenAt    time.Time     `json:"first_seen_at"`
	LastSeenAt     time.Time     `json:"last_seen_at"`
	MissingSince   *time.Time    `json:"missing_since"`
}

// Application is what a credential belongs to, or the vault that holds it.
type Application struct {
	ID              string            `json:"id"`
	Kind            string            `json:"kind"`
	ExternalID      string            `json:"external_id"`
	ClientID        *string           `json:"client_id"`
	Name            *string           `json:"name"`
	ManagedByVendor bool              `json:"managed_by_vendor"`
	Attributes      map[string]string `json:"attributes"`
}

// Provider is the identity provider and the connection that found the record.
type Provider struct {
	Name          string `json:"name"`
	Demonstration bool   `json:"demonstration"`
	ConnectionID  string `json:"connection_id"`
	Connection    string `json:"connection"`
}

// Owner is someone responsible for the application.
type Owner struct {
	Origin     string  `json:"origin"`
	ExternalID *string `json:"external_id"`
	Name       *string `json:"name"`
	Contact    *string `json:"contact"`
	SourceCall *string `json:"source_call"`
}

// Dependency is something that relies on the application or this credential.
type Dependency struct {
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Origin   string `json:"origin"`
	Status   string `json:"status"` // inferred or confirmed; never show one as the other
	Evidence string `json:"evidence"`
}

// RenewalStatus says what the inventory can tell about a renewal. Renewal
// workflows will add their own.
type RenewalStatus string

// Renewal statuses.
const (
	// NoRenewal: nothing points to a renewal.
	NoRenewal RenewalStatus = "none_seen"
	// LongerExists: the application has another credential of the same kind that
	// is valid now and expires later. It may be the replacement, or serve
	// something else. Only a person can tell. It never applies in a vault, whose
	// contents have nothing to do with each other.
	LongerExists RenewalStatus = "longer_exists"
)

// Method is a step of a renewal and how far the connector goes with it.
type Method struct {
	Capability connector.Capability `json:"capability"`
	Level      connector.Level      `json:"level"`
	Reason     string               `json:"reason,omitempty"`
}

// Sibling is another credential of the same application.
type Sibling struct {
	ID           string                   `json:"id"`
	Kind         connector.CredentialKind `json:"kind"`
	Name         *string                  `json:"name"`
	ExpiresAt    *time.Time               `json:"expires_at"`
	Signing      *bool                    `json:"signing"`
	MissingSince *time.Time               `json:"missing_since"`
}

// Detail is one record with its surroundings.
type Detail struct {
	Credential
	Siblings []Sibling `json:"siblings"`
}

// Summary counts all credentials that are present, whatever the filter.
type Summary struct {
	Present      int `json:"present"`
	Expired      int `json:"expired"`
	Within30Days int `json:"within_30_days"`
	WithoutOwner int `json:"without_owner"`
	Missing      int `json:"missing"` // not part of the other counts
}

// Page is one page of a filtered list.
type Page struct {
	Credentials []Credential `json:"credentials"`
	Total       int          `json:"total"` // that match the filter
	Summary     Summary      `json:"summary"`
}

// Filter chooses and orders records.
type Filter struct {
	where []string
	args  []any
	order string
	// Given holds the parameters that were used, for the audit log.
	Given map[string]string
}

var filters = map[string]map[string]string{
	"kind": {
		"client_secret":            `kind = 'client_secret'`,
		"certificate":              `kind = 'certificate'`,
		"saml_signing_certificate": `kind = 'saml_signing_certificate'`,
		"stored_secret":            `kind = 'stored_secret'`,
		"key":                      `kind = 'key'`,
	},
	"expiry": {
		"expired":        `expires_at <= now()`,
		"within_7_days":  `expires_at > now() AND ` + within(7),
		"within_30_days": `expires_at > now() AND ` + within(30),
		"within_90_days": `expires_at > now() AND ` + within(90),
		"later":          `expires_at > now() + interval '90 days'`,
		"unknown":        `expires_at IS NULL`,
	},
	"risk":  {"low": `level = 0`, "medium": `level = 1`, "high": `level = 2`, "critical": `level = 3`},
	"owner": {"any": `has_owner`, "none": `NOT has_owner`},
	"renewal_status": {
		string(NoRenewal):    `NOT longer_exists`,
		string(LongerExists): `longer_exists`,
	},
	"presence": {"present": `missing_since IS NULL`, "missing": `missing_since IS NOT NULL`, "all": `true`},
}

var sorts = map[string]string{
	"expires_at":     `expires_at`,
	"application":    `lower(app_name)`,
	"kind":           `kind`,
	"owner":          `(SELECT min(lower(COALESCE(o.display_name, o.external_id))) FROM application_owners o WHERE o.application_id = facts.application_id)`,
	"risk":           `level`,
	"renewal_status": `longer_exists`,
	"last_seen_at":   `last_seen_at`,
}

const maxSearch = 200

// ParseFilter reads a filter from a URL's query. It refuses what it does not
// know, because a mistyped filter would otherwise show or export everything.
// others are parameters that the caller reads itself.
func ParseFilter(query string, others ...string) (Filter, error) {
	f := Filter{Given: map[string]string{}}
	q, err := url.ParseQuery(query)
	if err != nil { // Go would drop the part it cannot read
		return f, auth.Invalid("The filters are not written correctly.")
	}
	for name, values := range q {
		if slices.Contains(others, name) {
			continue
		}
		v := values[0]
		if len(values) > 1 {
			return f, auth.Invalid("Give " + quoteKnown(name) + " only once.")
		}
		if v == "" {
			continue
		}
		switch name {
		case "sort":
			column, down := strings.CutPrefix(v, "-")
			by, ok := sorts[column]
			if !ok {
				return f, auth.Invalid("There is no such sort order.")
			}
			f.order = by
			if down {
				f.order += ` DESC`
			}
		case "q":
			if !utf8.ValidString(v) || strings.ContainsRune(v, 0) || utf8.RuneCountInString(v) > maxSearch {
				return f, auth.Invalid(fmt.Sprintf("Search for at most %d characters.", maxSearch))
			}
			if v = strings.TrimSpace(v); v == "" {
				continue
			}
			f.search(v)
		case "connection":
			f.add(`connection_id::text = %s`, v)
		default:
			choices, ok := filters[name]
			if !ok {
				return f, auth.Invalid("There is no such filter.")
			}
			sql, ok := choices[v]
			if !ok {
				return f, auth.Invalid("The filter " + name + " has no such value.")
			}
			f.where = append(f.where, sql)
		}
		f.Given[name] = v
	}
	if f.Given["presence"] == "" {
		f.where = append(f.where, filters["presence"]["present"])
	}
	if f.order == "" {
		f.order = sorts["expires_at"]
	}
	return f, nil
}

// quoteKnown does not repeat what the caller made up.
func quoteKnown(name string) string {
	if _, ok := filters[name]; ok || name == "q" || name == "sort" || name == "connection" {
		return name
	}
	return "each filter"
}

// add adds a condition. Each %s in it becomes the placeholder of v.
func (f *Filter) add(sql string, v any) {
	f.args = append(f.args, v)
	f.where = append(f.where, strings.ReplaceAll(sql, "%s", fmt.Sprintf("$%d", len(f.args))))
}

func (f *Filter) search(text string) {
	like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(text) + "%"
	sql := `(app_name ILIKE %s OR app_id ILIKE %s OR app_external_id ILIKE %s OR name ILIKE %s OR external_id ILIKE %s OR thumbprint ILIKE %s
		OR EXISTS (SELECT 1 FROM application_owners o WHERE o.application_id = facts.application_id
			AND (o.display_name ILIKE %s OR o.contact ILIKE %s OR o.external_id ILIKE %s)))`
	// Other tools write a thumbprint as AB:CD:EF or ab cd ef.
	if hex := strings.NewReplacer(":", "", " ", "").Replace(text); hex != text && len(hex) >= 8 && strings.Trim(hex, "0123456789abcdefABCDEF") == "" {
		f.args = append(f.args, "%"+hex+"%")
		sql = fmt.Sprintf(`(thumbprint ILIKE $%d OR `, len(f.args)) + sql + `)`
	}
	f.add(sql, like)
}

// Every query starts with this. "facts" has one row per credential.
var facts = `WITH base AS (
	SELECT c.id, c.kind, c.external_id, c.display_name AS name, c.thumbprint, c.valid_from, c.expires_at, c.signing,
		c.source_call, c.first_seen_at, c.last_seen_at, c.missing_since,
		a.id AS application_id, a.kind AS app_kind, a.external_id AS app_external_id, a.app_id, a.display_name AS app_name,
		a.managed_by_vendor, a.attributes, a.environment, n.id AS connection_id, n.name AS connection, n.connector,
		EXISTS (SELECT 1 FROM application_owners o WHERE o.application_id = a.id) AS has_owner,
		c.missing_since IS NULL AND a.kind <> 'vault' AND EXISTS (SELECT 1 FROM credentials l WHERE l.application_id = c.application_id AND l.kind = c.kind AND l.missing_since IS NULL
			AND l.expires_at > c.expires_at AND l.expires_at > now() AND (l.valid_from IS NULL OR l.valid_from <= now())) AS longer_exists
	FROM credentials c JOIN applications a ON a.id = c.application_id JOIN connections n ON n.id = a.connection_id
), judged AS (SELECT *, ` + reasonsSQL() + ` AS reasons FROM base
), facts AS (SELECT *, ` + levelSQL() + ` AS level FROM judged) `

// The page is chosen first, so that owners and dependencies are read only for it.
// Among equals, what expires soonest comes first.
const recordsSQL = `, page AS (SELECT *, row_number() OVER (ORDER BY %[1]s NULLS LAST, expires_at NULLS LAST, id) AS place FROM facts WHERE %[2]s ORDER BY place LIMIT $%[3]d OFFSET $%[4]d)
	SELECT id::text, kind, external_id, name, thumbprint, valid_from, expires_at, signing, environment, source_call, first_seen_at, last_seen_at, missing_since,
		application_id::text, app_kind, app_external_id, app_id, app_name, managed_by_vendor, attributes, connection_id::text, connection, connector,
		reasons, level, longer_exists,
		(SELECT COALESCE(json_agg(json_build_object('origin', o.origin, 'external_id', o.external_id, 'name', o.display_name, 'contact', o.contact,
			'source_call', o.source_call) ORDER BY o.display_name NULLS LAST, o.id), '[]') FROM application_owners o WHERE o.application_id = page.application_id),
		(SELECT COALESCE(json_agg(json_build_object('kind', d.kind, 'name', d.name, 'origin', d.origin, 'status', d.status, 'evidence', d.evidence)
			ORDER BY d.name, d.id), '[]') FROM dependencies d WHERE d.application_id = page.application_id AND (d.credential_id IS NULL OR d.credential_id = page.id))
	FROM page ORDER BY place`

// Service answers questions about the inventory.
type Service struct {
	db       *store.DB
	log      *audit.Log
	registry *connector.Registry
}

// New returns a Service.
func New(db *store.DB, log *audit.Log, registry *connector.Registry) *Service {
	return &Service{db, log, registry}
}

func (s *Service) records(ctx context.Context, tx pgx.Tx, f Filter, limit, offset int) ([]Credential, error) {
	args := append(slices.Clone(f.args), limit, offset)
	rows, err := tx.Query(ctx, facts+fmt.Sprintf(recordsSQL, f.order, strings.Join(f.where, " AND "), len(args)-1, len(args)), args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (c Credential, err error) {
		var connectorID string
		var codes []string
		var level *int
		var longer bool
		a, p := &c.Application, &c.Provider
		if err := row.Scan(&c.ID, &c.Kind, &c.ExternalID, &c.Name, &c.Thumbprint, &c.ValidFrom, &c.ExpiresAt, &c.Signing, &c.Environment, &c.SourceCall,
			&c.FirstSeenAt, &c.LastSeenAt, &c.MissingSince, &a.ID, &a.Kind, &a.ExternalID, &a.ClientID, &a.Name, &a.ManagedByVendor, &a.Attributes,
			&p.ConnectionID, &p.Connection, &connectorID, &codes, &level, &longer, &c.Owners, &c.Dependencies); err != nil {
			return c, err
		}
		c.Risk = risk(level, codes)
		c.RenewalStatus = NoRenewal
		if longer {
			c.RenewalStatus = LongerExists
		}
		p.Name = connectorID
		c.RenewalMethods = []Method{}
		if known, ok := s.registry.Get(connectorID); ok {
			d := known.Describe()
			p.Name, p.Demonstration = d.Name, d.Demonstration
			for _, x := range d.Capabilities {
				if x.Kind == c.Kind && x.Capability.Writes() {
					c.RenewalMethods = append(c.RenewalMethods, Method{x.Capability, x.Level, x.Reason})
				}
			}
		}
		return c, nil
	})
}

// List returns the records that match, from offset on.
func (s *Service) List(ctx context.Context, tenant string, f Filter, limit, offset int) (p Page, err error) {
	err = s.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		if p.Credentials, err = s.records(ctx, tx, f, limit, offset); err != nil {
			return err
		}
		n := &p.Summary
		return tx.QueryRow(ctx, facts+`SELECT count(*) FILTER (WHERE `+strings.Join(f.where, " AND ")+`),
			count(*) FILTER (WHERE missing_since IS NULL),
			count(*) FILTER (WHERE missing_since IS NULL AND `+filters["expiry"]["expired"]+`),
			count(*) FILTER (WHERE missing_since IS NULL AND `+filters["expiry"]["within_30_days"]+`),
			count(*) FILTER (WHERE missing_since IS NULL AND NOT has_owner),
			count(*) FILTER (WHERE missing_since IS NOT NULL) FROM facts`, f.args...).
			Scan(&p.Total, &n.Present, &n.Expired, &n.Within30Days, &n.WithoutOwner, &n.Missing)
	})
	return p, err
}

// ErrNotFound means that there is no such credential.
var ErrNotFound = errors.New("no such credential")

// Get returns one record, also if it is missing.
func (s *Service) Get(ctx context.Context, tenant, id string) (d Detail, err error) {
	err = s.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		f := Filter{order: `id`}
		f.add(`id::text = %s`, id)
		list, err := s.records(ctx, tx, f, 1, 0)
		if err != nil {
			return err
		}
		if len(list) == 0 {
			return ErrNotFound
		}
		d.Credential = list[0]
		rows, err := tx.Query(ctx, `SELECT id::text, kind, display_name, expires_at, signing, missing_since FROM credentials
			WHERE application_id = $1 AND id <> $2 ORDER BY missing_since IS NOT NULL, expires_at DESC NULLS LAST, id LIMIT 100`, d.Application.ID, d.ID)
		if err != nil {
			return err
		}
		d.Siblings, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (x Sibling, err error) {
			return x, row.Scan(&x.ID, &x.Kind, &x.Name, &x.ExpiresAt, &x.Signing, &x.MissingSince)
		})
		return err
	})
	return d, err
}
