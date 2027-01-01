package inventory

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/jackc/pgx/v5"

	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/auth"
	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/safetext"
)

// maxExport bounds the memory that one export takes.
var maxExport = 50_000

// Export returns every record that matches as a csv or json file. The export is
// audited, because the list shows where access is weak.
func (s *Service) Export(ctx context.Context, tenant string, actor audit.Actor, f Filter, format string) (file []byte, err error) {
	encode, ok := map[string]func([]Credential, Filter) ([]byte, error){"csv": toCSV, "json": toJSON}[format]
	if !ok {
		return nil, auth.Invalid("Choose csv or json as the format.")
	}
	var list []Credential
	err = s.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		if list, err = s.records(ctx, tx, f, maxExport+1, 0); err != nil {
			return err
		}
		if len(list) > maxExport {
			return auth.Invalid(fmt.Sprintf("An export holds at most %d credentials. Use a filter to export fewer.", maxExport))
		}
		if file, err = encode(list, f); err != nil {
			return err
		}
		return s.log.Append(ctx, tx, audit.Event{Category: "inventory", Action: "inventory.exported", Outcome: audit.Success, Actor: actor,
			TargetType: "inventory", TargetID: "credentials", Details: map[string]any{"format": format, "filters": f.Given, "credentials": len(list)}})
	})
	if err != nil {
		return nil, err
	}
	return file, nil
}

// toJSON keeps every value exact. Hidden characters are written as \u escapes,
// so that they can be seen in the file and read back unchanged.
func toJSON(list []Credential, f Filter) ([]byte, error) {
	raw, err := json.MarshalIndent(map[string]any{"exported_at": time.Now().UTC().Truncate(time.Second), "filters": f.Given, "credentials": list}, "", "  ")
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.Grow(len(raw))
	for _, r := range string(raw) {
		switch {
		case r == '\n' || !safetext.Hidden(r): // a line feed here is layout: inside text it is escaped
			b.WriteRune(r)
		case r > 0xFFFF:
			high, low := utf16.EncodeRune(r)
			fmt.Fprintf(&b, `\u%04x\u%04x`, high, low)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.Bytes(), nil
}

var kindNames = map[connector.CredentialKind]string{
	connector.ClientSecret: "Client secret", connector.Certificate: "Certificate", connector.SAMLCertificate: "SAML signing certificate",
	connector.StoredSecret: "Stored secret", connector.Key: "Key",
}

var renewalNames = map[RenewalStatus]string{NoRenewal: "None seen", LongerExists: "Later one exists"}

type column struct {
	name  string
	value func(Credential) string
}

// An empty cell means unknown, or none for a list.
var columns = []column{
	{"Application", func(c Credential) string { return text(c.Application.Name) }},
	{"Credential type", func(c Credential) string { return kindNames[c.Kind] }},
	{"Credential name", func(c Credential) string { return text(c.Name) }},
	{"Expires (UTC)", func(c Credential) string { return moment(c.ExpiresAt) }},
	{"Risk", func(c Credential) string {
		if c.Risk == nil {
			return ""
		}
		return c.Risk.Level
	}},
	{"Risk reasons", func(c Credential) string {
		if c.Risk == nil {
			return ""
		}
		return join(c.Risk.Reasons, " ", func(r Reason) string { return r.Text })
	}},
	{"Renewal", func(c Credential) string { return renewalNames[c.RenewalStatus] }},
	{"Owners", func(c Credential) string {
		return join(c.Owners, "; ", func(o Owner) string {
			for _, v := range []*string{o.Name, o.Contact, o.ExternalID} {
				if v != nil {
					return *v
				}
			}
			return ""
		})
	}},
	{"What relies on it", func(c Credential) string {
		return join(c.Dependencies, "; ", func(d Dependency) string { return d.Name + " (" + d.Status + ")" })
	}},
	{"Environment", func(c Credential) string { return text(c.Environment) }},
	{"Identity provider", func(c Credential) string { return c.Provider.Name }},
	{"Made-up data", func(c Credential) string { return yesNo(&c.Provider.Demonstration) }},
	{"Connection", func(c Credential) string { return c.Provider.Connection }},
	{"Signs now", func(c Credential) string { return yesNo(c.Signing) }},
	{"Valid from (UTC)", func(c Credential) string { return moment(c.ValidFrom) }},
	{"First seen (UTC)", func(c Credential) string { return moment(&c.FirstSeenAt) }},
	{"Last seen (UTC)", func(c Credential) string { return moment(&c.LastSeenAt) }},
	{"Missing since (UTC)", func(c Credential) string { return moment(c.MissingSince) }},
	{"Renewal methods", func(c Credential) string {
		return join(c.RenewalMethods, "; ", func(m Method) string { return string(m.Capability) + ": " + string(m.Level) })
	}},
	{"Evidence", func(c Credential) string { return c.SourceCall }},
	{"Thumbprint", func(c Credential) string { return text(c.Thumbprint) }},
	{"Credential ID at provider", func(c Credential) string { return c.ExternalID }},
	{"Client ID", func(c Credential) string { return text(c.Application.ClientID) }},
	{"Application ID at provider", func(c Credential) string { return c.Application.ExternalID }},
	{"Keyphoenix ID", func(c Credential) string { return c.ID }},
}

func toCSV(list []Credential, _ Filter) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString("\uFEFF") // without it, Excel misreads letters outside ASCII
	w := csv.NewWriter(&b)
	w.UseCRLF = true
	line := make([]string, len(columns))
	for i, c := range columns {
		line[i] = c.name
	}
	if err := w.Write(line); err != nil {
		return nil, err
	}
	for _, c := range list {
		for i, col := range columns {
			line[i] = safetext.Cell(col.value(c))
		}
		if err := w.Write(line); err != nil {
			return nil, err
		}
	}
	w.Flush()
	return b.Bytes(), w.Error()
}

func text(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func moment(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.DateTime) // spreadsheets recognize this as a date
}

func yesNo(b *bool) string {
	switch {
	case b == nil:
		return ""
	case *b:
		return "yes"
	}
	return "no"
}

func join[T any](list []T, separator string, fn func(T) string) string {
	parts := make([]string, len(list))
	for i, v := range list {
		parts[i] = fn(v)
	}
	return strings.Join(parts, separator)
}
