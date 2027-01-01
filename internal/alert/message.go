package alert

import (
	"bytes"
	"cmp"
	"fmt"
	"math"
	"mime"
	"mime/quotedprintable"
	"slices"
	"strings"
	"time"

	"github.com/tkingovr/keyphoenix/internal/safetext"
)

// payload is the body of a webhook. It has what someone needs to act and no
// more: no directory identifiers, thumbprints or owners.
type payload struct {
	Type      string      `json:"type"` // alerts.raised or alerts.test
	Timestamp time.Time   `json:"timestamp"`
	Data      payloadData `json:"data"`
}

type payloadData struct {
	Text          string         `json:"text"`
	URL           string         `json:"url"`
	Demonstration bool           `json:"demonstration"`
	Alerts        []payloadAlert `json:"alerts"`
}

type payloadAlert struct {
	ID             string     `json:"id"`
	Kind           string     `json:"kind"`
	Text           string     `json:"text"`
	Subject        string     `json:"subject"`
	CredentialKind string     `json:"credential_kind,omitempty"`
	CredentialName string     `json:"credential_name,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	DaysLeft       *int       `json:"days_left,omitempty"`
	Critical       bool       `json:"critical"`
	Escalated      bool       `json:"escalated"`
}

func (s sender) payload(m *outgoing, now time.Time) payload {
	p := payload{Type: "alerts.raised", Timestamp: now.UTC().Truncate(time.Second),
		Data: payloadData{Text: headline(m, now), URL: s.link + "/alerts", Demonstration: demonstration(m), Alerts: []payloadAlert{}}}
	if m.kind == "test" {
		p.Type = "alerts.test"
	}
	for _, a := range m.alerts {
		x := payloadAlert{ID: a.ID, Kind: a.Kind, Text: sentence(a, now), Subject: visible(deref(a.Subject)),
			CredentialKind: deref(a.CredentialKind), CredentialName: visible(deref(a.CredentialName)), Critical: a.Critical, Escalated: a.Escalations > 0}
		if a.ExpiresAt != nil {
			at, days := a.ExpiresAt.UTC(), daysLeft(*a.ExpiresAt, now)
			x.ExpiresAt, x.DaysLeft = &at, &days
		}
		p.Data.Alerts = append(p.Data.Alerts, x)
	}
	return p
}

// compose returns a complete email. Text from a provider appears only in the
// body, encoded, so it cannot add a header.
func (s sender) compose(m *outgoing, from, to string, now time.Time) ([]byte, error) {
	var text strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&text, format+"\r\n", args...) }
	line("%s", headline(m, now))
	if demonstration(m) {
		line("")
		line("This comes from the demonstration connection. The data is made up.")
	}
	leftover := func(a Alert) bool { return !a.Critical && a.ExpiresAt != nil && !a.ExpiresAt.After(now) }
	for _, group := range []struct {
		title string
		in    func(Alert) bool
	}{
		{"Critical", func(a Alert) bool { return a.Critical }},
		{"Coming up", func(a Alert) bool { return !a.Critical && !leftover(a) }},
		{"Already expired when Keyphoenix first saw them", leftover},
	} {
		first := true
		for _, a := range m.alerts {
			if !group.in(a) {
				continue
			}
			if first {
				line("")
				line("%s", group.title)
				first = false
			}
			line("")
			line("- %s", sentence(a, now))
		}
	}
	line("")
	line("Open Keyphoenix: %s/alerts", s.link)
	if slices.ContainsFunc(m.alerts, func(a Alert) bool { return a.Critical }) {
		line("")
		line("Critical alerts are sent again until someone takes them on there.")
	}

	var out bytes.Buffer
	domain := from[strings.LastIndex(from, "@")+1:]
	for _, h := range [][2]string{
		{"From", "Keyphoenix <" + from + ">"}, {"To", "<" + to + ">"},
		{"Subject", mime.QEncoding.Encode("utf-8", headline(m, now))},
		{"Date", now.Format(time.RFC1123Z)}, {"Message-ID", "<" + m.id + "@" + domain + ">"},
		{"Auto-Submitted", "auto-generated"}, {"MIME-Version", "1.0"},
		{"Content-Type", "text/plain; charset=utf-8"}, {"Content-Transfer-Encoding", "quoted-printable"},
	} {
		out.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	out.WriteString("\r\n")
	q := quotedprintable.NewWriter(&out)
	if _, err := q.Write([]byte(text.String())); err != nil {
		return nil, err
	}
	return out.Bytes(), q.Close()
}

// headline sums a message up without any text from a provider.
func headline(m *outgoing, now time.Time) string {
	if m.kind == "test" {
		return "Test message from Keyphoenix"
	}
	var expired, soon, problems, escalated int
	for _, a := range m.alerts {
		switch {
		case a.ExpiresAt == nil:
			problems++
		case !a.ExpiresAt.After(now):
			expired++
		default:
			soon++
		}
		if a.Escalations > 0 {
			escalated++
		}
	}
	var parts []string
	if expired > 0 {
		parts = append(parts, count(expired, "credential")+" expired")
	}
	if soon > 0 {
		verb := " expire soon"
		if soon == 1 {
			verb = " expires soon"
		}
		parts = append(parts, count(soon, "credential")+verb)
	}
	if problems > 0 {
		parts = append(parts, count(problems, "problem")+" with monitoring")
	}
	text := strings.Join(parts, ", ")
	if escalated > 0 {
		text = "Still open: " + text
	}
	if demonstration(m) {
		text = "[Demonstration] " + text
	}
	return text
}

func count(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %ss", n, one)
}

func demonstration(m *outgoing) bool {
	for _, a := range m.alerts {
		if a.Demonstration {
			return true
		}
	}
	return false
}

var kindText = map[string]string{"client_secret": "client secret", "certificate": "certificate", "saml_signing_certificate": "SAML signing certificate",
	"stored_secret": "stored secret", "key": "key"}

// sentence describes one alert.
func sentence(a Alert, now time.Time) string {
	subject := quoted(deref(a.Subject), "an application without a name")
	switch a.Kind {
	case ScanProblem:
		return "Scans of the connection " + subject + " have a problem. " + visible(a.Detail)
	case DeliveryProblem:
		return "Alerts to the channel " + subject + " do not arrive. " + visible(a.Detail)
	}
	when := fmt.Sprintf("expired on %s", a.ExpiresAt.UTC().Format("2 January 2006"))
	if days := daysLeft(*a.ExpiresAt, now); days > 0 {
		when = fmt.Sprintf("expires in %s, on %s", count(days, "day"), a.ExpiresAt.UTC().Format("2 January 2006"))
	}
	if a.Kind == CertificateExpiry {
		return "Keyphoenix's own certificate for the connection " + subject + " " + when + ". Without a valid one, Keyphoenix can no longer read this connection."
	}
	text := subject + ": " + cmp.Or(kindText[deref(a.CredentialKind)], "credential") + " " + quoted(deref(a.CredentialName), "without a name") + " " + when + "."
	if a.NewerExists {
		if deref(a.CredentialKind) == "saml_signing_certificate" {
			text += " A newer one exists, but this one may still be signing."
		} else {
			text += " A newer one exists. Keyphoenix cannot tell whether the application uses it."
		}
	}
	return text
}

// daysLeft rounds up, so that "1 day" means at most 24 hours. It is 0 once expired.
func daysLeft(at, now time.Time) int {
	return max(0, int(math.Ceil(at.Sub(now).Hours()/24)))
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func quoted(s, unknown string) string {
	if s == "" {
		return unknown
	}
	return "\"" + visible(s) + "\""
}

// links breaks up addresses, so that mail programs do not turn them into links.
var links = strings.NewReplacer("://", "[:]//", "www.", "www[.]", "WWW.", "WWW[.]")

// visible makes a provider's text safe to read in a message. Anyone who can
// register an application chooses its name.
func visible(s string) string {
	if r := []rune(s); len(r) > 120 {
		s = string(r[:120]) + "…"
	}
	return links.Replace(safetext.Visible(s))
}
