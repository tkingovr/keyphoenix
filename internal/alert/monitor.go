package alert

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/config"
	"github.com/tkingovr/keyphoenix/internal/connection"
	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/scan"
	"github.com/tkingovr/keyphoenix/internal/secretbox"
	"github.com/tkingovr/keyphoenix/internal/store"
)

const (
	lookEvery = time.Minute     // between looks for due scans and alerts
	pollEvery = 2 * time.Second // between looks for messages to send
	// After a first scan that did not read everything, the next follows soon.
	// Only the second one in a row raises an alert.
	retrySoon = 15 * time.Minute
	// A connection whose scans keep failing is tried at least this often.
	retryLater = 4 * time.Hour
	// maxItems is how many alerts share one message. The rest follow in the next.
	maxItems = 100
	// A channel counts as broken after this many failures in a row.
	brokenAfter = 3
)

// Worker schedules scans, decides which alerts are due and sends them. It runs
// in the process that takes no requests from the network.
type Worker struct {
	db       *store.DB
	log      *audit.Log
	box      *secretbox.Box
	registry *connector.Registry
	scans    *scan.Service
	sender   sender
	now      func() time.Time
}

// NewWorker returns a Worker. link is Keyphoenix's own public address.
func NewWorker(db *store.DB, log *audit.Log, keys *secretbox.Keyring, registry *connector.Registry, delivery config.Alerts, link string) (*Worker, error) {
	box, err := secretbox.New(keys)
	if err != nil {
		return nil, err
	}
	return &Worker{db: db, log: log, box: box, registry: registry, scans: scan.New(db, log, registry),
		sender: newSender(delivery, link), now: time.Now}, nil
}

// Run works until ctx ends. Close the database only after it returns.
func (w *Worker) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { every(ctx, lookEvery, "alert monitor failed", w.Look) })
	wg.Go(func() {
		every(ctx, pollEvery, "alert delivery failed", func(ctx context.Context) error {
			for ctx.Err() == nil {
				if sent, err := w.SendNext(ctx); err != nil || !sent {
					return err
				}
			}
			return nil
		})
	})
	wg.Wait()
}

func every(ctx context.Context, pause time.Duration, failed string, do func(context.Context) error) {
	for ctx.Err() == nil {
		if err := do(ctx); err != nil && ctx.Err() == nil {
			slog.Error(failed, "error", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(pause):
		}
	}
}

// Look starts the scans that are due, updates the alerts and queues messages.
func (w *Worker) Look(ctx context.Context) error {
	tenants, err := w.db.Tenants(ctx)
	if err != nil {
		return err
	}
	for _, tenant := range tenants {
		// A problem with scheduling must not hold back alerts.
		err = errors.Join(err, w.schedule(ctx, tenant), w.evaluate(ctx, tenant))
	}
	return err
}

// schedule asks for a scan of each connection that is due.
func (w *Worker) schedule(ctx context.Context, tenant string) error {
	type candidate struct {
		id, connector string
		tested        bool
		active        bool
		last          *time.Time
		ends          []scan.Status // how the last two scans ended, newest first
	}
	var settings Settings
	var list []candidate
	err := w.db.InTenant(ctx, tenant, func(tx pgx.Tx) (err error) {
		if settings, err = loadSettings(ctx, tx); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT c.id::text, c.connector,
				EXISTS (SELECT 1 FROM connection_checks k WHERE k.connection_id = c.id AND k.status <> 'failed'),
				EXISTS (SELECT 1 FROM scans s WHERE s.connection_id = c.id AND s.finished_at IS NULL),
				(SELECT max(requested_at) FROM scans s WHERE s.connection_id = c.id),
				ARRAY(SELECT status FROM scans s WHERE s.connection_id = c.id AND s.finished_at IS NOT NULL ORDER BY requested_at DESC LIMIT 2)
			FROM connections c ORDER BY c.created_at`)
		if err != nil {
			return err
		}
		list, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (c candidate, err error) {
			return c, row.Scan(&c.id, &c.connector, &c.tested, &c.active, &c.last, &c.ends)
		})
		return err
	})
	if err != nil || settings.ScanHours == 0 {
		return err
	}
	var failed error
	for _, c := range list {
		conn, ok := w.registry.Get(c.connector)
		if !ok || c.active || !w.registry.CanDiscover(c.connector) {
			continue
		}
		if c.last == nil {
			// Until a first test succeeds, someone is still setting this up.
			if conn.Describe().UsesCertificate && !c.tested {
				continue
			}
		} else if w.now().Before(c.last.Add(pauseAfter(c.ends, time.Duration(settings.ScanHours)*time.Hour))) {
			continue
		}
		_, err := w.scans.Request(ctx, tenant, audit.System, c.id)
		if err != nil && !errors.Is(err, scan.ErrActive) && !errors.Is(err, connection.ErrNotFound) {
			failed = errors.Join(failed, err)
		}
	}
	return failed
}

// pauseAfter is the time between scans, depending on how the last two ended.
func pauseAfter(ends []scan.Status, interval time.Duration) time.Duration {
	switch {
	case len(ends) == 0 || ends[0] == scan.Completed:
		return interval
	case len(ends) == 1 || ends[1] == scan.Completed:
		return min(interval, retrySoon)
	case ends[0] == scan.Failed:
		return min(interval, retryLater)
	}
	return interval
}

// conditions is everything that needs attention right now, one row each.
// $1 is the time, $2 the thresholds, $3 the hours between scans and $4 how many
// failures make a channel count as broken.
//
// A credential counts as present until a complete scan did not see it, so a
// scan that fails or reads only a part never ends an alert.
const conditions = `WITH expiring AS (
	SELECT 'credential_expiry' AS kind, c.id AS subject_id, a.connection_id, a.display_name AS subject, c.kind AS credential_kind, c.display_name AS credential_name,
		c.expires_at, c.expires_at > c.first_seen_at AS escalates
	FROM credentials c JOIN applications a ON a.id = c.application_id WHERE c.missing_since IS NULL AND c.expires_at IS NOT NULL
		-- A SAML certificate that is known not to sign cannot cause an outage.
		AND c.signing IS DISTINCT FROM false
	UNION ALL
	SELECT 'certificate_expiry', x.id, x.connection_id, c.name, NULL, NULL, x.not_after, true
	FROM connection_certificates x JOIN connections c ON c.id = x.connection_id WHERE x.state = 'active'
), scanned AS (
	SELECT c.id, c.name, last.*, $3::int > 0 AND ever.good < $1::timestamptz - make_interval(hours => 2 * $3::int) AS stale, ever.good, ever.active
	FROM connections c
	CROSS JOIN LATERAL (
		SELECT COALESCE(max(finished_at) FILTER (WHERE status IN ('completed', 'partial')), min(requested_at)) AS good, COALESCE(bool_or(finished_at IS NULL), false) AS active
		FROM scans WHERE connection_id = c.id) ever
	CROSS JOIN LATERAL (
		SELECT count(*) = 2 AND bool_and(status <> 'completed') AS bad, (array_agg(COALESCE(problem, 'The scan could not read everything.') ORDER BY requested_at DESC))[1] AS problem
		FROM (SELECT status, problem, requested_at FROM scans WHERE connection_id = c.id AND finished_at IS NOT NULL ORDER BY requested_at DESC LIMIT 2) two) last
), condition AS (
	SELECT e.*, '' AS detail, s.stage FROM expiring e CROSS JOIN LATERAL (
		SELECT CASE WHEN e.expires_at <= $1 THEN 0 ELSE
			(SELECT min(t) FROM unnest($2::int[]) t WHERE e.expires_at <= $1 + make_interval(hours => 24 * t)) END AS stage) s
	WHERE s.stage IS NOT NULL
	UNION ALL
	SELECT 'scan_problem', s.id, s.id, s.name, NULL, NULL, NULL, true,
		CASE WHEN s.stale THEN 'Nothing was read since ' || to_char(s.good AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') || ' UTC, so alerts may be missing or out of date. ' ELSE '' END || COALESCE(s.problem, ''),
		CASE WHEN s.stale THEN 0 ELSE 1 END
	FROM scanned s
	-- While a scan is under way it may put things right, so nothing new is
	-- raised, but what was raised stays.
	WHERE (s.stale OR s.bad) AND (NOT s.active OR EXISTS (SELECT 1 FROM alerts x WHERE x.kind = 'scan_problem' AND x.subject_id = s.id AND x.resolved_at IS NULL))
	UNION ALL
	SELECT 'delivery_problem', h.id, NULL, h.name, NULL, NULL, NULL, true, COALESCE(m.problem, ''), 0
	FROM alert_channels h JOIN alert_messages m ON m.channel_id = h.id
	WHERE h.enabled AND m.kind = 'alerts' AND m.status IN ('waiting', 'sending') AND m.failures >= $4::int
) `

// evaluate brings the alerts in line with the conditions and queues messages.
// It is written so that running it again, or late, changes nothing twice.
func (w *Worker) evaluate(ctx context.Context, tenant string) error {
	now := w.now().UTC()
	var demos []string
	for _, d := range w.registry.Describe() {
		if d.Demonstration {
			demos = append(demos, d.ID)
		}
	}
	return w.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		if err := store.Lock(ctx, tx, store.LockAlerts); err != nil {
			return err
		}
		s, err := loadSettings(ctx, tx)
		if err != nil {
			return err
		}
		for _, step := range []struct {
			sql  string
			args []any
		}{
			// Over: the condition is gone, or the date moved.
			{conditions + `UPDATE alerts x SET resolved_at = $1, resolution = CASE
					WHEN x.kind IN ('scan_problem', 'delivery_problem') THEN 'over'
					WHEN x.connection_id IS NULL THEN 'connection_removed'
					WHEN x.kind = 'credential_expiry' AND EXISTS (SELECT 1 FROM credentials c WHERE c.id = x.subject_id AND c.missing_since IS NOT NULL) THEN 'credential_removed'
					WHEN x.kind = 'credential_expiry' AND EXISTS (SELECT 1 FROM credentials c WHERE c.id = x.subject_id AND c.expires_at IS DISTINCT FROM x.expires_at) THEN 'expiry_changed'
					WHEN x.kind = 'credential_expiry' AND EXISTS (SELECT 1 FROM credentials c WHERE c.id = x.subject_id AND c.signing = false) THEN 'not_signing'
					WHEN x.kind = 'certificate_expiry' AND EXISTS (SELECT 1 FROM connection_certificates c WHERE c.id = x.subject_id AND c.state = 'retired') THEN 'over'
					ELSE 'out_of_range' END
				WHERE x.resolved_at IS NULL AND NOT EXISTS (SELECT 1 FROM condition c
					WHERE c.kind = x.kind AND c.subject_id = x.subject_id AND c.expires_at IS NOT DISTINCT FROM x.expires_at)`,
				[]any{now, s.Thresholds, s.ScanHours, brokenAfter}},
			// New, or past the next threshold. That makes it urgent again even if
			// someone had acknowledged it, and expiry escalates at once.
			{conditions + `INSERT INTO alerts AS x (kind, subject_id, subject, connection_id, connection_name, demonstration, credential_kind, credential_name,
					expires_at, detail, stage, escalates, opened_at)
				SELECT c.kind, c.subject_id, c.subject, c.connection_id, n.name, COALESCE(n.connector = ANY($5::text[]), false), c.credential_kind, c.credential_name,
					c.expires_at, c.detail, c.stage, c.escalates, $1 FROM condition c LEFT JOIN connections n ON n.id = c.connection_id
				ON CONFLICT (tenant_id, kind, subject_id) WHERE resolved_at IS NULL DO UPDATE SET
					stage = excluded.stage, detail = excluded.detail, subject = excluded.subject, credential_name = excluded.credential_name, connection_name = excluded.connection_name,
					escalations = CASE WHEN excluded.stage = 0 AND x.escalates THEN x.escalations + 1 WHEN x.acknowledged_at IS NOT NULL THEN 0 ELSE x.escalations END,
					escalated_at = CASE WHEN excluded.stage = 0 AND x.escalates THEN $1 WHEN x.acknowledged_at IS NOT NULL THEN NULL ELSE x.escalated_at END,
					critical_since = CASE WHEN x.acknowledged_at IS NULL THEN x.critical_since END,
					acknowledged_at = NULL, acknowledged_by = NULL
				WHERE excluded.stage < x.stage`,
				[]any{now, s.Thresholds, s.ScanHours, brokenAfter, demos}},
			{`UPDATE alerts SET critical_since = CASE WHEN critical_since IS NULL THEN $1::timestamptz END
				WHERE resolved_at IS NULL AND (critical_since IS NULL) = (escalates AND
					stage <= CASE WHEN kind IN ('credential_expiry', 'certificate_expiry') THEN $2::int ELSE 0 END)`,
				[]any{now, s.CriticalDays}},
			{`UPDATE alerts SET escalations = escalations + 1, escalated_at = $1
				WHERE resolved_at IS NULL AND acknowledged_at IS NULL AND escalates AND critical_since IS NOT NULL
				AND COALESCE(escalated_at, critical_since) <= $1::timestamptz - make_interval(hours => $2::int)`,
				[]any{now, s.EscalateHours}},
		} {
			if _, err := tx.Exec(ctx, step.sql, step.args...); err != nil {
				return err
			}
		}
		if err := w.queue(ctx, tx, now); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO alert_monitor (checked_at, mail_from) VALUES ($1, NULLIF($2, ''))
			ON CONFLICT (tenant_id) DO UPDATE SET checked_at = excluded.checked_at, mail_from = excluded.mail_from`, now, w.sender.from())
		return err
	})
}

// queue gives each channel one message with everything it has not heard yet.
// That includes a channel that was just added or turned back on.
func (w *Worker) queue(ctx context.Context, tx pgx.Tx, now time.Time) error {
	rows, err := tx.Query(ctx, `SELECT id::text FROM alert_channels h WHERE enabled AND NOT EXISTS (
		SELECT 1 FROM alert_messages m WHERE m.channel_id = h.id AND m.kind = 'alerts' AND m.status IN ('waiting', 'sending')) FOR SHARE`)
	if err != nil {
		return err
	}
	channels, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, channel := range channels {
		if _, err := tx.Exec(ctx, `WITH due AS (
				SELECT a.id, a.stage, a.escalations FROM alerts a JOIN alert_channels h ON h.id = $1
				WHERE a.resolved_at IS NULL AND a.acknowledged_at IS NULL AND (h.receives = 'all' OR a.escalations > 0)
				-- A channel cannot report that it is broken itself.
				AND NOT (a.kind = 'delivery_problem' AND a.subject_id = h.id)
				AND NOT EXISTS (SELECT 1 FROM alert_message_items i
					WHERE i.alert_id = a.id AND i.channel_id = h.id AND i.stage = a.stage AND i.escalation = a.escalations)
				ORDER BY a.stage, a.expires_at LIMIT $3
			), message AS (
				INSERT INTO alert_messages (channel_id, channel_name, channel_kind, kind, created_at, next_attempt_at)
				SELECT id, name, kind, 'alerts', $2, $2 FROM alert_channels WHERE id = $1 AND EXISTS (SELECT 1 FROM due) RETURNING id
			)
			INSERT INTO alert_message_items (alert_id, channel_id, stage, escalation, message_id)
			SELECT due.id, $1, due.stage, due.escalations, message.id FROM due, message`, channel, now, maxItems); err != nil {
			return err
		}
	}
	return nil
}
