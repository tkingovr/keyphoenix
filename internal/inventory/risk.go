package inventory

import (
	"fmt"
	"slices"
	"strings"
)

// Risk levels, from low to critical.
var Levels = []string{"low", "medium", "high", "critical"}

// Reason is one fact that sets a credential's risk.
type Reason struct {
	Code string `json:"code"`
	Text string `json:"text"`
}

// Risk is a fixed judgment from facts in the inventory. The most serious reason
// sets the level. Without a reason it is low.
type Risk struct {
	Level   string   `json:"level"`
	Reasons []Reason `json:"reasons"`
}

type rule struct {
	code, level, text string
	when              string // SQL over the columns of "facts" below
}

// The rules. The first group is about expiry, and only its first match counts.
// A SAML certificate that is known not to sign has no expiry to worry about yet.
// docs/architecture.md explains them.
var expiryRules = []rule{
	{"not_signing", "low", "Does not sign now, so its expiry interrupts nothing.", `signing IS FALSE`},
	{"expiry_unknown", "medium", "The provider does not say when it expires.", `expires_at IS NULL`},
	{"expired_longer_exists", "medium", "Expired. The application has another credential of this type that is still valid. Check that nothing uses this one.",
		`expires_at <= now() AND longer_exists AND kind <> 'saml_signing_certificate'`},
	// A vault does not refuse a secret because it expired.
	{"expired_in_vault", "critical", "Expired. The vault may still hand it out, but what it opens may no longer accept it.", `expires_at <= now() AND app_kind = 'vault'`},
	{"expired", "critical", "Expired. Whatever still uses it no longer works.", `expires_at <= now()`},
	{"expires_7", "critical", "Expires within 7 days.", within(7)},
	{"expires_30", "high", "Expires within 30 days.", within(30)},
	{"expires_90", "medium", "Expires within 90 days.", within(90)},
}

var otherRules = []rule{
	{"no_owner", "medium", "No owner is known, so nobody is known to be responsible for renewing it.", `NOT has_owner`},
	{"long_lived", "medium", "A client secret that is valid for more than two years. If it leaks, it stays useful for a long time.",
		`kind = 'client_secret' AND expires_at > valid_from + interval '2 years 1 day'`},
}

func within(days int) string { return fmt.Sprintf(`expires_at <= now() + interval '%d days'`, days) }

var allRules = slices.Concat(expiryRules, otherRules)

// reasonsSQL yields the codes of the rules that match.
func reasonsSQL() string {
	var b strings.Builder
	b.WriteString(`CASE WHEN missing_since IS NOT NULL THEN '{}'::text[] ELSE array_remove(ARRAY[CASE`)
	for _, r := range expiryRules {
		fmt.Fprintf(&b, ` WHEN %s THEN '%s'`, r.when, r.code)
	}
	b.WriteString(` END`)
	for _, r := range otherRules {
		fmt.Fprintf(&b, `, CASE WHEN %s THEN '%s' END`, r.when, r.code)
	}
	b.WriteString(`]::text[], NULL) END`)
	return b.String()
}

// levelSQL yields the position in Levels, or NULL for a missing credential.
func levelSQL() string {
	var b strings.Builder
	b.WriteString(`CASE WHEN missing_since IS NOT NULL THEN NULL`)
	for i := len(Levels) - 1; i > 0; i-- {
		var codes []string
		for _, r := range allRules {
			if r.level == Levels[i] {
				codes = append(codes, "'"+r.code+"'")
			}
		}
		fmt.Fprintf(&b, ` WHEN reasons && ARRAY[%s] THEN %d`, strings.Join(codes, ", "), i)
	}
	b.WriteString(` ELSE 0 END`)
	return b.String()
}

func risk(level *int, codes []string) *Risk {
	if level == nil {
		return nil
	}
	r := &Risk{Level: Levels[*level], Reasons: []Reason{}}
	for _, code := range codes {
		i := slices.IndexFunc(allRules, func(x rule) bool { return x.code == code })
		r.Reasons = append(r.Reasons, Reason{code, allRules[i].text})
	}
	return r
}
