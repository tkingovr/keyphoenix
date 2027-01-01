package inventory

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/connector/demo"
	"github.com/tkingovr/keyphoenix/internal/secretbox"
	"github.com/tkingovr/keyphoenix/internal/store"
	"github.com/tkingovr/keyphoenix/internal/store/storetest"
)

var ctx = context.Background()

type env struct {
	t          *testing.T
	db         *store.DB
	admin      *pgxpool.Pool
	service    *Service
	connection string
}

func start(t *testing.T) *env {
	t.Helper()
	db := storetest.Open(t)
	log, err := audit.New(db, storetest.Keyring(t, db, secretbox.AuditChain), storetest.Keyring(t, db, secretbox.AuditCheckpoints))
	if err != nil {
		t.Fatal(err)
	}
	registry, err := connector.NewRegistry(demo.Connector{})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, db: db, admin: storetest.Admin(t, db), service: New(db, log, registry)}
	e.connection = e.insert(`INSERT INTO connections (tenant_id, connector, name, config) VALUES ($1, 'demo', 'c', '{}') RETURNING id::text`, db.DefaultTenant)
	return e
}

func (e *env) insert(sql string, args ...any) (id string) {
	e.t.Helper()
	if err := e.admin.QueryRow(ctx, sql, args...).Scan(&id); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
	return id
}

// app adds an application with one owner, unless owner is empty.
func (e *env) app(name, owner string) string {
	e.t.Helper()
	id := e.insert(`INSERT INTO applications (tenant_id, connection_id, kind, external_id, app_id, display_name, source_call)
		VALUES ($1, $2, 'app_registration', 'app-' || $3, 'client-' || $3, $3, 'GET /applications') RETURNING id::text`, e.db.DefaultTenant, e.connection, name)
	if owner != "" {
		e.insert(`INSERT INTO application_owners (tenant_id, application_id, origin, external_id, display_name, source_call)
			VALUES ($1, $2, 'discovered', 'user-' || $3, $3, 'GET /owners') RETURNING id::text`, e.db.DefaultTenant, id, owner)
	}
	return id
}

// credential adds one that runs from and until some days from now. more sets further columns.
func (e *env) credential(app, kind, name string, from, until string, more ...string) string {
	e.t.Helper()
	columns, values := "", ""
	for i := 0; i < len(more); i += 2 {
		columns, values = columns+", "+more[i], values+", "+more[i+1]
	}
	at := func(days string) string {
		if days == "" {
			return "NULL"
		}
		return "now() + interval '" + days + " days'"
	}
	return e.insert(`INSERT INTO credentials (tenant_id, application_id, kind, external_id, display_name, source_call, valid_from, expires_at`+columns+`)
		VALUES ($1, $2, $3, 'id-' || $4, $4, 'GET /applications', `+at(from)+`, `+at(until)+values+`) RETURNING id::text`, e.db.DefaultTenant, app, kind, name)
}

func (e *env) filter(query string) Filter {
	e.t.Helper()
	f, err := ParseFilter(query)
	if err != nil {
		e.t.Fatalf("%s: %v", query, err)
	}
	return f
}

// want checks which credentials a query finds, and in which order.
func (e *env) want(query string, names ...string) Page {
	e.t.Helper()
	p, err := e.service.List(ctx, e.db.DefaultTenant, e.filter(query), 100, 0)
	if err != nil {
		e.t.Fatalf("%s: %v", query, err)
	}
	var got []string
	for _, c := range p.Credentials {
		got = append(got, text(c.Name))
	}
	if !slices.Equal(got, names) || p.Total != len(names) {
		e.t.Errorf("%q found %v (total %d), want %v", query, got, p.Total, names)
	}
	return p
}

func TestRisk(t *testing.T) {
	e := start(t)
	owned, orphan, rotated, saml := e.app("Owned", "Ada"), e.app("Orphan", ""), e.app("Rotated", "Ada"), e.app("SSO", "Ada")
	cases := []struct {
		id, level, reasons string
		renewal            RenewalStatus
	}{
		{e.credential(owned, "certificate", "a", "-300", "-1"), "critical", "expired", NoRenewal},
		{e.credential(owned, "client_secret", "b", "-300", "6.9"), "critical", "expires_7", LongerExists},
		{e.credential(owned, "client_secret", "c", "-300", "7.1"), "high", "expires_30", LongerExists},
		{e.credential(owned, "client_secret", "d", "-300", "30.1"), "medium", "expires_90", LongerExists},
		{e.credential(owned, "client_secret", "e", "-300", "90.1"), "low", "", LongerExists},
		{e.credential(owned, "client_secret", "f", "-1", "900"), "medium", "long_lived", NoRenewal},
		{e.credential(owned, "client_secret", "gone", "-1", "3", "missing_since", "now()"), "", "", NoRenewal},
		{e.credential(orphan, "certificate", "g", "-1", "300"), "medium", "no_owner", NoRenewal},
		{e.credential(orphan, "client_secret", "h", "-1", ""), "medium", "expiry_unknown no_owner", NoRenewal},
		{e.credential(rotated, "client_secret", "old", "-300", "-1"), "medium", "expired_longer_exists", LongerExists},
		{e.credential(rotated, "client_secret", "new", "-1", "300"), "low", "", NoRenewal},
		// A newer certificate helps nobody until it is the one that signs.
		{e.credential(saml, "saml_signing_certificate", "signs", "-900", "-1", "signing", "true"), "critical", "expired", LongerExists},
		{e.credential(saml, "saml_signing_certificate", "waits", "-1", "5", "signing", "false"), "low", "not_signing", LongerExists},
		{e.credential(saml, "saml_signing_certificate", "unclear", "-1", "20"), "high", "expires_30", NoRenewal},
		{e.credential(saml, "saml_signing_certificate", "future", "10", "900", "signing", "false"), "low", "not_signing", NoRenewal},
	}
	// Other secrets in a vault say nothing about this one, however long they last.
	vault := e.app("Vault", "Ada")
	if _, err := e.admin.Exec(ctx, `UPDATE applications SET kind = 'vault' WHERE id = $1`, vault); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"stored_secret", "key", "certificate"} {
		add := func(name, until, level, reasons string) {
			cases = append(cases, struct {
				id, level, reasons string
				renewal            RenewalStatus
			}{e.credential(vault, kind, kind+name, "-900", until), level, reasons, NoRenewal})
		}
		add("expired", "-1", "critical", "expired_in_vault")
		add("soon", "5", "critical", "expires_7")
		add("later", "300", "low", "")
	}
	for _, c := range cases {
		d, err := e.service.Get(ctx, e.db.DefaultTenant, c.id)
		if err != nil {
			t.Fatal(err)
		}
		level, codes := "", []string{}
		if d.Risk != nil {
			level = d.Risk.Level
			for _, r := range d.Risk.Reasons {
				codes = append(codes, r.Code)
			}
		}
		if level != c.level || strings.Join(codes, " ") != c.reasons || d.RenewalStatus != c.renewal {
			t.Errorf("%s: %q because of %v, renewal %s; want %q because of %q, renewal %s", *d.Name, level, codes, d.RenewalStatus, c.level, c.reasons, c.renewal)
		}
	}
}

// A kind without a filter or a name would be shown, but could not be found or read.
func TestEveryKindIsKnown(t *testing.T) {
	for _, k := range connector.Kinds {
		if filters["kind"][string(k)] == "" || kindNames[k] == "" {
			t.Errorf("%s has no filter or no name", k)
		}
	}
}

func TestSearchFilterSort(t *testing.T) {
	e := start(t)
	payroll, desk := e.app("Payroll", "Zoe"), e.app("helpdesk 100%", "")
	e.credential(payroll, "client_secret", "nightly", "-300", "12")
	e.credential(payroll, "certificate", "cert", "-300", "65", "thumbprint", "'3F1C9A5E0B7D42868C11'")
	e.credential(desk, "client_secret", "old", "-300", "-5")
	e.credential(desk, "client_secret", "open", "-300", "")
	e.credential(desk, "client_secret", "gone", "-300", "3", "missing_since", "now()")

	p := e.want("", "old", "nightly", "cert", "open")
	if want := (Summary{Present: 4, Expired: 1, Within30Days: 1, WithoutOwner: 2, Missing: 1}); p.Summary != want {
		t.Errorf("summary %+v, want %+v", p.Summary, want)
	}
	if again := e.want("kind=certificate", "cert"); again.Summary != p.Summary {
		t.Errorf("a filter changed the summary: %+v", again.Summary)
	}
	e.want("sort=-expires_at", "cert", "nightly", "old", "open")
	e.want("sort=application&kind=client_secret&expiry=expired", "old")
	e.want("sort=-risk&owner=any", "nightly", "cert")
	e.want("sort=owner&expiry=within_90_days", "nightly", "cert")
	e.want("expiry=within_7_days")
	e.want("expiry=unknown", "open")
	e.want("presence=missing", "gone")
	e.want("presence=all&owner=none", "old", "gone", "open")
	e.want("risk=high", "nightly")
	e.want("connection="+e.connection+"&expiry=expired", "old")
	e.want("connection=nonsense")
	for sort := range sorts {
		for _, sign := range []string{"", "-"} {
			if _, err := e.service.List(ctx, e.db.DefaultTenant, e.filter("sort="+sign+sort), 2, 1); err != nil {
				t.Errorf("sort by %s%s: %v", sign, sort, err)
			}
		}
	}

	e.want("q=PAYROLL", "nightly", "cert")
	e.want("q=zoe", "nightly", "cert")
	e.want("q=client-Pay", "nightly", "cert")
	e.want("q=id-old", "old")
	e.want("q=3f:1c:9a:5e:0b", "cert")
	e.want("q=3f+1c+9a+5e+0b", "cert")
	e.want("q=100%25", "old", "open")
	e.want("q=%25", "old", "open") // a percent sign is not a wildcard
	e.want("q=_")
	e.want(`q=%5C`)
	e.want("q=" + url.QueryEscape("' OR 1=1 --"))

	first, _ := e.service.List(ctx, e.db.DefaultTenant, e.filter(""), 3, 0)
	second, _ := e.service.List(ctx, e.db.DefaultTenant, e.filter(""), 3, 3)
	if len(first.Credentials) != 3 || len(second.Credentials) != 1 || second.Total != 4 {
		t.Errorf("pages of %d and %d", len(first.Credentials), len(second.Credentials))
	}
}

func TestDependenciesBelongToTheirCredential(t *testing.T) {
	e := start(t)
	app := e.app("App", "Ada")
	one, two := e.credential(app, "client_secret", "one", "-1", "300"), e.credential(app, "client_secret", "two", "-1", "300")
	add := `INSERT INTO dependencies (tenant_id, application_id, credential_id, kind, name, origin, evidence) VALUES ($1, $2, $3, 'other', $4, 'manual', 'said so') RETURNING id::text`
	e.insert(add, e.db.DefaultTenant, app, nil, "all")
	e.insert(add, e.db.DefaultTenant, app, one, "only one")
	for id, want := range map[string]int{one: 2, two: 1} {
		d, err := e.service.Get(ctx, e.db.DefaultTenant, id)
		if err != nil || len(d.Dependencies) != want || d.Dependencies[0].Status != "inferred" || len(d.Siblings) != 1 {
			t.Errorf("got %+v, %v; want %d dependencies", d, err, want)
		}
	}
}

func TestExport(t *testing.T) {
	e := start(t)
	hostile := "=cmd|' /C calc'!A0;\u202Eevil\n\"x\""
	app := e.app(hostile, "+Ada")
	e.credential(app, "client_secret", "Größe \U000E0041", "-300", "12")
	actor := audit.Actor{Type: "user", ID: "1", Name: "Ada"}

	file, err := e.service.Export(ctx, e.db.DefaultTenant, actor, e.filter("kind=client_secret"), "csv")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(file), "\uFEFF"))).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatal(rows, err)
	}
	cell := func(name string) string { return rows[1][slices.Index(rows[0], name)] }
	for name, want := range map[string]string{
		"Application": "'=cmd|' /C calc'!A0;[U+202E]evil[U+000A]\"x\"", "Owners": "'+Ada", "Credential name": "Größe [U+E0041]",
		"Risk": "high", "Risk reasons": "Expires within 30 days.", "Made-up data": "yes", "Environment": "", "Signs now": "",
		"Renewal methods": "create: unavailable; rotate: unavailable; revoke: unavailable",
	} {
		if got := cell(name); got != want {
			t.Errorf("%s is %q, want %q", name, got, want)
		}
	}

	file, err = e.service.Export(ctx, e.db.DefaultTenant, actor, e.filter(""), "json")
	if err != nil {
		t.Fatal(err)
	}
	var out struct{ Credentials []Credential }
	if err := json.Unmarshal(file, &out); err != nil || *out.Credentials[0].Application.Name != hostile || *out.Credentials[0].Name != "Größe \U000E0041" {
		t.Errorf("JSON changed the names: %v %+v", err, out)
	}
	if strings.ContainsAny(string(file), "\u202E\U000E0041") {
		t.Error("JSON hides characters")
	}

	var details string
	if err := e.admin.QueryRow(ctx, `SELECT string_agg(actor_name || details, ' ' ORDER BY seq) FROM audit_events WHERE action = 'inventory.exported'`).Scan(&details); err != nil ||
		strings.Count(details, "Ada") != 2 || !strings.Contains(details, "client_secret") {
		t.Errorf("audit log: %s %v", details, err)
	}

	defer func(n int) { maxExport = n }(maxExport)
	maxExport = 0
	if _, err := e.service.Export(ctx, e.db.DefaultTenant, actor, e.filter(""), "csv"); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Errorf("an export that is too large: %v", err)
	}
}

func TestTenants(t *testing.T) {
	e := start(t)
	id := e.credential(e.app("App", "Ada"), "client_secret", "one", "-1", "300")
	other := e.insert(`INSERT INTO tenants (name) VALUES ('other') RETURNING id::text`)
	p, err := e.service.List(ctx, other, e.filter("presence=all"), 100, 0)
	if err != nil || len(p.Credentials) != 0 || p.Total != 0 || p.Summary != (Summary{}) {
		t.Errorf("another tenant sees %+v, %v", p, err)
	}
	if _, err := e.service.Get(ctx, other, id); err != ErrNotFound {
		t.Errorf("another tenant reads a record: %v", err)
	}
	file, err := e.service.Export(ctx, other, audit.System, e.filter("presence=all"), "csv")
	if err != nil || strings.Count(string(file), "\r\n") != 1 {
		t.Errorf("another tenant exports %s, %v", file, err)
	}
}

func TestPagesOfEqualRecords(t *testing.T) {
	e := start(t)
	app := e.app("App", "Ada")
	if _, err := e.admin.Exec(ctx, fmt.Sprintf(`INSERT INTO credentials (tenant_id, application_id, kind, external_id, source_call, expires_at)
		SELECT '%s', '%s', 'certificate', 'x' || i, 'GET', now() + i * interval '1 hour' FROM generate_series(1, 300) i`, e.db.DefaultTenant, app)); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for offset := 0; offset < 300; offset += 100 {
		p, err := e.service.List(ctx, e.db.DefaultTenant, e.filter("sort=application"), 100, offset)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range p.Credentials {
			seen[c.ID] = true
		}
	}
	if len(seen) != 300 {
		t.Errorf("pages of equal records show %d of 300", len(seen))
	}
}
