package scan

import (
	"context"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/store"
)

const (
	batchSize = 50  // applications saved in one transaction
	maxText   = 500 // characters kept of a name or other free text
)

// writer saves one scan's records in batches.
type writer struct {
	db     *store.DB
	log    *audit.Log
	job    job
	buffer []connector.Application
	counts Counts
	err    error // the first failure to save; nothing is saved after it
}

func (w *writer) add(ctx context.Context, a connector.Application) error {
	if w.err != nil {
		return w.err
	}
	w.buffer = append(w.buffer, a)
	if len(w.buffer) >= batchSize {
		w.flush(ctx)
	}
	return w.err
}

// flush saves the buffered records and their audit entries together.
func (w *writer) flush(ctx context.Context) {
	if w.err != nil || len(w.buffer) == 0 {
		return
	}
	counts := w.counts
	w.err = w.db.InTenant(ctx, w.job.tenant, func(tx pgx.Tx) error {
		if err := hold(ctx, tx, w.job); err != nil {
			return err
		}
		var events []audit.Event
		for _, a := range w.buffer {
			more, err := w.save(ctx, tx, a, &counts)
			if err != nil {
				return err
			}
			events = append(events, more...)
		}
		return w.append(ctx, tx, events)
	})
	if w.err == nil {
		w.counts, w.buffer = counts, w.buffer[:0]
	}
}

func (w *writer) append(ctx context.Context, tx pgx.Tx, events []audit.Event) error {
	for _, e := range events {
		if err := w.log.Append(ctx, tx, e); err != nil {
			return err
		}
	}
	return nil
}

// facts are the details of a credential whose changes are audited.
type facts struct {
	name, thumbprint *string
	from, until      *time.Time
	signing          *bool
}

func (w *writer) save(ctx context.Context, tx pgx.Tx, a connector.Application, counts *Counts) (events []audit.Event, err error) {
	attributes := map[string]string{}
	for k, v := range a.Attributes {
		attributes[clean(k)] = clean(v)
	}
	var app string
	err = tx.QueryRow(ctx, `INSERT INTO applications (connection_id, kind, external_id, app_id, display_name, attributes, managed_by_vendor, source_call, last_scan_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (connection_id, kind, external_id) DO UPDATE SET app_id = excluded.app_id, display_name = excluded.display_name,
			attributes = excluded.attributes, managed_by_vendor = excluded.managed_by_vendor, source_call = excluded.source_call,
			last_scan_id = excluded.last_scan_id, last_seen_at = now(), missing_since = NULL
		RETURNING id::text`,
		w.job.connectionID, a.Kind, a.ExternalID, known(a.AppID), known(a.DisplayName), attributes, a.ManagedByVendor, clean(a.SourceCall), w.job.id).Scan(&app)
	if err != nil {
		return nil, err
	}

	type stored struct {
		facts
		missing bool
	}
	before := map[string]stored{}
	rows, err := tx.Query(ctx, `SELECT kind, external_id, display_name, thumbprint, valid_from, expires_at, signing, missing_since IS NOT NULL
		FROM credentials WHERE application_id = $1`, app)
	if err != nil {
		return nil, err
	}
	var kind, external string
	var s stored
	if _, err := pgx.ForEachRow(rows, []any{&kind, &external, &s.name, &s.thumbprint, &s.from, &s.until, &s.signing, &s.missing}, func() error {
		before[kind+"/"+external] = s
		return nil
	}); err != nil {
		return nil, err
	}

	batch := &pgx.Batch{}
	for _, c := range a.Credentials {
		now := facts{known(c.DisplayName), known(c.Thumbprint), moment(c.ValidFrom), moment(c.ExpiresAt), c.Signing}
		var action string
		details := w.describe(c.Kind, c.ExternalID, app, a.DisplayName)
		old, existed := before[string(c.Kind)+"/"+c.ExternalID]
		from, to := changes(old.facts, now)
		switch {
		case !existed:
			action = "credential.found"
			details["now"] = to
			counts.New++
		case old.missing:
			action = "credential.returned"
			details["before"], details["now"] = from, to
			counts.Returned++
		case len(to) > 0:
			action = "credential.changed"
			details["before"], details["now"] = from, to
			counts.Changed++
		}
		batch.Queue(`INSERT INTO credentials (application_id, kind, external_id, display_name, thumbprint, valid_from, expires_at, signing, source_call, last_scan_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			ON CONFLICT (application_id, kind, external_id) DO UPDATE SET display_name = excluded.display_name, thumbprint = excluded.thumbprint,
				valid_from = excluded.valid_from, expires_at = excluded.expires_at, signing = excluded.signing, source_call = excluded.source_call,
				last_scan_id = excluded.last_scan_id, last_seen_at = now(), missing_since = NULL
			RETURNING id::text`,
			app, c.Kind, c.ExternalID, now.name, now.thumbprint, now.from, now.until, now.signing, clean(c.SourceCall), w.job.id).
			QueryRow(func(row pgx.Row) error {
				var id string
				if err := row.Scan(&id); err != nil {
					return err
				}
				if action != "" && !(w.job.first && !existed) {
					events = append(events, credentialEvent(action, id, details))
				}
				return nil
			})
	}
	for _, o := range a.Owners {
		// An owner that a person entered stays as entered.
		batch.Queue(`INSERT INTO application_owners (application_id, origin, external_id, display_name, source_call, last_scan_id)
			VALUES ($1, 'discovered', $2, $3, $4, $5)
			ON CONFLICT (application_id, external_id) DO UPDATE SET display_name = excluded.display_name, source_call = excluded.source_call,
				last_scan_id = excluded.last_scan_id, last_seen_at = now()
			WHERE application_owners.origin = 'discovered'`, app, o.ExternalID, known(o.DisplayName), clean(o.SourceCall), w.job.id)
	}
	for _, d := range a.Dependencies {
		// A link that a person confirmed keeps the evidence they saw.
		batch.Queue(`INSERT INTO dependencies (application_id, kind, name, external_id, origin, evidence, last_scan_id, last_seen_at)
			VALUES ($1, $2, $3, $4, 'discovered', $5, $6, now())
			ON CONFLICT (application_id, kind, (COALESCE('id:' || external_id, 'name:' || name))) WHERE origin = 'discovered'
			DO UPDATE SET name = excluded.name, last_scan_id = excluded.last_scan_id, last_seen_at = now(),
				evidence = CASE dependencies.status WHEN 'confirmed' THEN dependencies.evidence ELSE excluded.evidence END`,
			app, d.Kind, clean(d.Name), known(d.TargetID), clean(d.Evidence), w.job.id)
	}
	err = tx.SendBatch(ctx, batch).Close() // runs the functions above, which add to events
	return events, err
}

// finish records how the scan ended. Only here, and only if the scan read
// everything, are records marked as missing.
func (w *writer) finish(ctx context.Context, problem string, gaps []connector.Gap) error {
	j := w.job
	return w.db.InTenant(ctx, j.tenant, func(tx pgx.Tx) error {
		if err := hold(ctx, tx, j); err != nil {
			return err
		}
		counts := w.counts
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM applications WHERE connection_id = $1 AND last_scan_id = $2),
			(SELECT count(*) FROM credentials c JOIN applications a ON a.id = c.application_id WHERE a.connection_id = $1 AND c.last_scan_id = $2)`,
			j.connectionID, j.id).Scan(&counts.Applications, &counts.Credentials); err != nil {
			return err
		}
		kept := make([]connector.Gap, 0, min(len(gaps), MaxGaps)+1)
		for _, g := range gaps[:min(len(gaps), MaxGaps)] {
			kept = append(kept, connector.Gap{Call: clean(g.Call), Reason: clean(g.Reason)})
		}
		counts.Gaps = len(gaps)
		if problem == "" && counts.Applications == 0 {
			// Lost access can look like an empty answer. Do not believe it.
			var had bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM applications WHERE connection_id = $1 AND missing_since IS NULL)`, j.connectionID).Scan(&had); err != nil {
				return err
			}
			if had {
				kept = append(kept, connector.Gap{Reason: "The provider listed no applications at all, although earlier scans found some. Keyphoenix kept its records."})
				counts.Gaps++
			}
		}
		status, outcome := Completed, audit.Success
		var reason *string
		switch {
		case problem != "":
			status, outcome, reason = Failed, audit.Failure, &problem
		case counts.Gaps > 0:
			status = Partial
		}
		// The other side of a link may have been read after the link.
		if _, err := tx.Exec(ctx, `UPDATE dependencies d SET target_application_id = t.id FROM applications a, applications t
			WHERE a.id = d.application_id AND a.connection_id = $1 AND d.last_scan_id = $2 AND t.connection_id = $1 AND t.external_id = d.external_id
			AND t.kind = CASE d.kind WHEN 'application' THEN 'app_registration' WHEN 'service_principal' THEN 'service_principal' END
			AND d.target_application_id IS DISTINCT FROM t.id`, j.connectionID, j.id); err != nil {
			return err
		}
		var events []audit.Event
		if status == Completed {
			var err error
			if events, err = w.markMissing(ctx, tx); err != nil {
				return err
			}
			counts.Missing = len(events)
		}
		if _, err := tx.Exec(ctx, `UPDATE scans SET status = $2, finished_at = now(), heartbeat_at = NULL, problem = $3, gaps = $4, counts = $5 WHERE id = $1`,
			j.id, status, reason, kept, counts); err != nil {
			return err
		}
		details := map[string]any{"connection_id": j.connectionID, "status": status, "counts": counts, "first": j.first}
		if problem != "" {
			details["problem"] = problem
		}
		return w.append(ctx, tx, append(events, event("scan.finished", outcome, audit.System, j.id, details)))
	})
}

// markMissing marks what a complete scan did not see. Owners and inferred links
// have no history of their own, so they go. What a person entered or confirmed
// stays, as do the owners and links of an application that is itself missing.
func (w *writer) markMissing(ctx context.Context, tx pgx.Tx) (events []audit.Event, err error) {
	args := []any{w.job.connectionID, w.job.id}
	for _, sql := range []string{
		`UPDATE applications SET missing_since = now() WHERE connection_id = $1 AND missing_since IS NULL AND last_scan_id IS DISTINCT FROM $2`,
		`DELETE FROM application_owners o USING applications a WHERE a.id = o.application_id AND a.connection_id = $1 AND a.last_scan_id = $2
			AND o.origin = 'discovered' AND o.last_scan_id IS DISTINCT FROM $2`,
		`DELETE FROM dependencies d USING applications a WHERE a.id = d.application_id AND a.connection_id = $1 AND a.last_scan_id = $2
			AND d.origin = 'discovered' AND d.status = 'inferred' AND d.last_scan_id IS DISTINCT FROM $2`,
	} {
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			return nil, err
		}
	}
	rows, err := tx.Query(ctx, `UPDATE credentials c SET missing_since = now() FROM applications a
		WHERE a.id = c.application_id AND a.connection_id = $1 AND c.missing_since IS NULL AND c.last_scan_id IS DISTINCT FROM $2
		RETURNING c.id::text, c.kind, c.external_id, a.id::text, COALESCE(a.display_name, ''), c.expires_at`, args...)
	if err != nil {
		return nil, err
	}
	var id, kind, external, app, appName string
	var until *time.Time
	_, err = pgx.ForEachRow(rows, []any{&id, &kind, &external, &app, &appName, &until}, func() error {
		details := w.describe(connector.CredentialKind(kind), external, app, appName)
		details["expires_at"] = until
		events = append(events, credentialEvent("credential.missing", id, details))
		return nil
	})
	return events, err
}

func (w *writer) describe(kind connector.CredentialKind, external, app, appName string) map[string]any {
	return map[string]any{"kind": kind, "external_id": external, "application_id": app, "application": clean(appName), "scan_id": w.job.id}
}

func credentialEvent(action, id string, details map[string]any) audit.Event {
	return audit.Event{Category: "credential", Action: action, Outcome: audit.Success, Actor: audit.System,
		TargetType: "credential", TargetID: id, Details: details}
}

// changes returns the details that differ, as they were and as they are.
func changes(old, now facts) (before, after map[string]any) {
	before, after = map[string]any{}, map[string]any{}
	differ(before, after, "name", old.name, now.name, func(a, b string) bool { return a == b })
	differ(before, after, "thumbprint", old.thumbprint, now.thumbprint, func(a, b string) bool { return a == b })
	differ(before, after, "valid_from", old.from, now.from, time.Time.Equal)
	differ(before, after, "expires_at", old.until, now.until, time.Time.Equal)
	differ(before, after, "signing", old.signing, now.signing, func(a, b bool) bool { return a == b })
	return before, after
}

func differ[T any](before, after map[string]any, name string, old, now *T, same func(a, b T) bool) {
	if old == nil && now == nil || old != nil && now != nil && same(*old, *now) {
		return
	}
	before[name], after[name] = old, now
}

// clean makes a provider's text safe to store. Anyone who can register an
// application chooses its name, and a character that PostgreSQL refuses must
// not stop the scan. Text that looks like a secret is not kept. Unusual but
// valid characters stay: whoever displays the text has to make them visible.
func clean(s string) string {
	s = audit.Redact(strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "\uFFFD"))
	if utf8.RuneCountInString(s) > maxText {
		s = string([]rune(s)[:maxText-1]) + "…"
	}
	return s
}

// known returns nil, which means unknown, for text the provider did not supply.
func known(s string) *string {
	if s == "" {
		return nil
	}
	s = clean(s)
	return &s
}

// moment returns nil for an unknown time, and otherwise what PostgreSQL stores.
func moment(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = t.UTC().Truncate(time.Microsecond)
	return &t
}
