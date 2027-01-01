// Package alert warns people before credentials expire.
//
// Service is for the web server: it changes settings and shows alerts. Worker
// schedules scans, decides which alerts are due and sends them. They share only
// the database, so the process that takes requests from the network never
// connects to an address that someone entered.
package alert

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/auth"
	"github.com/tkingovr/keyphoenix/internal/secretbox"
	"github.com/tkingovr/keyphoenix/internal/store"
)

// Settings say when to look and when to speak up.
type Settings struct {
	// Thresholds are days before expiry, largest first. Expiry itself always
	// raises an alert.
	Thresholds []int `json:"thresholds"`
	// CriticalDays is the threshold from which an alert is critical, or 0 for
	// only once it expired.
	CriticalDays int `json:"critical_days"`
	// EscalateHours is how often a critical alert that nobody acknowledged is
	// sent again.
	EscalateHours int `json:"escalate_hours"`
	// ScanHours is the time between scheduled scans. 0 turns them off.
	ScanHours int `json:"scan_hours"`
}

// Defaults apply until an administrator changes them.
var Defaults = Settings{Thresholds: []int{90, 60, 30, 14, 7, 1}, CriticalDays: 7, EscalateHours: 24, ScanHours: 24}

func (s Settings) clean() (Settings, error) {
	s.Thresholds = slices.Clone(s.Thresholds)
	slices.Sort(s.Thresholds)
	s.Thresholds = slices.Compact(s.Thresholds)
	slices.Reverse(s.Thresholds)
	switch {
	case len(s.Thresholds) == 0 || len(s.Thresholds) > 12:
		return s, auth.Invalid("Choose between 1 and 12 thresholds.")
	case s.Thresholds[0] > 730 || s.Thresholds[len(s.Thresholds)-1] < 1:
		return s, auth.Invalid("A threshold must be between 1 and 730 days.")
	case s.CriticalDays != 0 && !slices.Contains(s.Thresholds, s.CriticalDays):
		return s, auth.Invalid("Alerts can become critical only at one of the thresholds, or at expiry.")
	case s.EscalateHours < 1 || s.EscalateHours > 168:
		return s, auth.Invalid("Escalate every 1 to 168 hours.")
	case s.ScanHours < 0 || s.ScanHours > 168:
		return s, auth.Invalid("Scan every 1 to 168 hours, or 0 to turn scheduled scans off.")
	}
	return s, nil
}

// Overview is the settings page's state.
type Overview struct {
	Settings
	// CheckedAt is when the worker last looked for due alerts. If that is long
	// ago, nobody is watching.
	CheckedAt *time.Time `json:"checked_at"`
	// MailReady says whether the operator set up a mail server.
	MailReady bool `json:"mail_ready"`
	// Channels is how many are turned on.
	Channels int `json:"channels"`
}

// Channel is a place that alerts go to.
type Channel struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"` // email or webhook
	Name     string `json:"name"`
	Receives string `json:"receives"` // all or escalations
	Enabled  bool   `json:"enabled"`
	// Label is the email address, or only the host of a webhook, because the
	// rest of its address often works like a password.
	Label     string    `json:"label"`
	CreatedAt time.Time `json:"created_at"`
}

// Alert is something that needs attention, or did.
type Alert struct {
	ID             string     `json:"id"`
	Kind           string     `json:"kind"`
	Subject        *string    `json:"subject"`
	ConnectionID   *string    `json:"connection_id"`
	ConnectionName *string    `json:"connection_name"`
	Demonstration  bool       `json:"demonstration"`
	CredentialID   *string    `json:"credential_id"`
	CredentialKind *string    `json:"credential_kind"`
	CredentialName *string    `json:"credential_name"`
	ExpiresAt      *time.Time `json:"expires_at"`
	Detail         string     `json:"detail"`
	Critical       bool       `json:"critical"`
	Escalations    int        `json:"escalations"`
	// NewerExists says that the application has another credential of the same
	// kind that lasts longer. It does not prove that anything uses it.
	NewerExists    bool       `json:"newer_exists"`
	OpenedAt       time.Time  `json:"opened_at"`
	AcknowledgedAt *time.Time `json:"acknowledged_at"`
	AcknowledgedBy *string    `json:"acknowledged_by"`
	ResolvedAt     *time.Time `json:"resolved_at"`
	Resolution     *string    `json:"resolution"`
}

// Kinds of alerts.
const (
	CredentialExpiry  = "credential_expiry"
	CertificateExpiry = "certificate_expiry" // Keyphoenix's own
	ScanProblem       = "scan_problem"
	DeliveryProblem   = "delivery_problem"
)

// Message is one email or webhook call.
type Message struct {
	ID            string     `json:"id"`
	ChannelID     *string    `json:"channel_id"`
	ChannelName   string     `json:"channel_name"`
	ChannelKind   string     `json:"channel_kind"`
	Kind          string     `json:"kind"`   // alerts or test
	Status        string     `json:"status"` // waiting, sending, sent or failed
	CreatedAt     time.Time  `json:"created_at"`
	FinishedAt    *time.Time `json:"finished_at"`
	NextAttemptAt *time.Time `json:"next_attempt_at"`
	Failures      int        `json:"failures"`
	Problem       *string    `json:"problem"`
	Alerts        int        `json:"alerts"`
	Escalated     int        `json:"escalated"`
}

// MaxChannels bounds how many messages one alert can cause.
const MaxChannels = 20

// Service is the web server's side.
type Service struct {
	db  *store.DB
	log *audit.Log
	box *secretbox.Box
}

// New returns a Service. keys encrypts the channels' private details.
func New(db *store.DB, log *audit.Log, keys *secretbox.Keyring) (*Service, error) {
	box, err := secretbox.New(keys)
	return &Service{db, log, box}, err
}

func event(actor audit.Actor, action, outcome, targetType, id string, details map[string]any) audit.Event {
	return audit.Event{Category: "alert", Action: action, Outcome: outcome, Actor: actor, TargetType: targetType, TargetID: id, Details: details}
}

func loadSettings(ctx context.Context, tx pgx.Tx) (s Settings, err error) {
	err = tx.QueryRow(ctx, `SELECT thresholds, critical_days, escalate_hours, scan_hours FROM alert_settings`).
		Scan(&s.Thresholds, &s.CriticalDays, &s.EscalateHours, &s.ScanHours)
	if errors.Is(err, pgx.ErrNoRows) {
		return Defaults, nil
	}
	return s, err
}

// Overview returns the settings and whether alerts can work.
func (s *Service) Overview(ctx context.Context, tenant string) (o Overview, err error) {
	err = s.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		if o.Settings, err = loadSettings(ctx, tx); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM alert_channels WHERE enabled`).Scan(&o.Channels); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT checked_at, mail_from IS NOT NULL FROM alert_monitor`).Scan(&o.CheckedAt, &o.MailReady)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return o, err
}

// SaveSettings replaces the settings.
func (s *Service) SaveSettings(ctx context.Context, p *auth.Principal, in Settings) error {
	in, err := in.clean()
	if err != nil {
		return err
	}
	return s.db.InTenant(ctx, p.Tenant, func(tx pgx.Tx) error {
		before, err := loadSettings(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO alert_settings (thresholds, critical_days, escalate_hours, scan_hours) VALUES ($1, $2, $3, $4)
			ON CONFLICT (tenant_id) DO UPDATE SET thresholds = excluded.thresholds, critical_days = excluded.critical_days,
				escalate_hours = excluded.escalate_hours, scan_hours = excluded.scan_hours`,
			in.Thresholds, in.CriticalDays, in.EscalateHours, in.ScanHours); err != nil {
			return err
		}
		return s.log.Append(ctx, tx, event(p.Actor(), "alert.settings_changed", audit.Success, "alert_settings", p.Tenant, map[string]any{"before": before, "now": in}))
	})
}

const channelColumns = `id::text, kind, name, receives, enabled, label, created_at`

func channelRow(row pgx.CollectableRow) (c Channel, err error) {
	return c, row.Scan(&c.ID, &c.Kind, &c.Name, &c.Receives, &c.Enabled, &c.Label, &c.CreatedAt)
}

// Channels lists where alerts go.
func (s *Service) Channels(ctx context.Context, tenant string) (list []Channel, err error) {
	err = s.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+channelColumns+` FROM alert_channels ORDER BY name`)
		if err != nil {
			return err
		}
		list, err = pgx.CollectRows(rows, channelRow)
		return err
	})
	return list, err
}

// cleanTarget checks an address as far as that is possible without contacting
// it. The worker's guarded client decides whether it may be reached.
func cleanTarget(kind, target string) (clean, label string, err error) {
	target = strings.TrimSpace(target)
	if len(target) > 2000 {
		return "", "", auth.Invalid("This address is too long.")
	}
	switch kind {
	case "email":
		a, err := mail.ParseAddress(target)
		ascii := !strings.ContainsFunc(target, func(r rune) bool { return r <= ' ' || r > '~' })
		if err != nil || a.Address != target || !ascii || len(target) > 254 {
			return "", "", auth.Invalid("Enter one email address, such as it-team@example.com.")
		}
		return target, target, nil
	case "webhook":
		u, err := url.Parse(target)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
			return "", "", auth.Invalid("Enter an address that starts with https:// and contains no username or password.")
		}
		u.Host = strings.ToLower(u.Host)
		return u.String(), u.Host, nil
	}
	return "", "", auth.Invalid("Choose email or webhook.")
}

func cleanReceives(v string) error {
	if v != "all" && v != "escalations" {
		return auth.Invalid("Choose whether the channel receives all alerts or only escalations.")
	}
	return nil
}

// channelContext ties an encrypted value to its place, so it cannot be moved
// to another channel.
func channelContext(field, tenant, id string) string {
	return "alert_channels." + field + "/" + tenant + "/" + id
}

// CreateChannel adds a channel. For a webhook it returns the secret that signs
// messages, which is shown only this once.
func (s *Service) CreateChannel(ctx context.Context, p *auth.Principal, kind, name, target, receives string) (c Channel, secret string, err error) {
	if name, err = auth.CleanName(name); err != nil {
		return c, "", err
	}
	if err = cleanReceives(receives); err != nil {
		return c, "", err
	}
	target, label, err := cleanTarget(kind, target)
	if err != nil {
		return c, "", err
	}
	err = s.db.InTenant(ctx, p.Tenant, func(tx pgx.Tx) error {
		var id string
		var count int
		if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text, (SELECT count(*) FROM alert_channels)`).Scan(&id, &count); err != nil {
			return err
		}
		if count >= MaxChannels {
			return auth.Invalid(fmt.Sprintf("There can be at most %d channels.", MaxChannels))
		}
		var signing []byte
		if kind == "webhook" {
			key := secretbox.NewKey()
			secret = secretText(key)
			signing = s.box.Seal(key, channelContext("signing", p.Tenant, id))
		}
		rows, err := tx.Query(ctx, `INSERT INTO alert_channels (id, kind, name, receives, label, target, signing) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING `+channelColumns,
			id, kind, name, receives, label, s.box.Seal([]byte(target), channelContext("target", p.Tenant, id)), signing)
		if err != nil {
			return err
		}
		if c, err = pgx.CollectExactlyOneRow(rows, channelRow); err != nil {
			return err
		}
		return s.log.Append(ctx, tx, event(p.Actor(), "alert.channel_created", audit.Success, "alert_channel", id,
			map[string]any{"name": name, "kind": kind, "address": label, "receives": receives}))
	})
	if store.IsUnique(err) {
		return c, "", auth.Invalid("Another channel has this name.")
	}
	return c, secret, err
}

// UpdateChannel changes everything but the address. To change that, add a new
// channel: alerts would otherwise silently start going somewhere else.
func (s *Service) UpdateChannel(ctx context.Context, p *auth.Principal, id, name, receives string, enabled bool) (c Channel, err error) {
	if name, err = auth.CleanName(name); err != nil {
		return c, err
	}
	if err = cleanReceives(receives); err != nil {
		return c, err
	}
	err = s.db.InTenant(ctx, p.Tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `UPDATE alert_channels SET name = $2, receives = $3, enabled = $4 WHERE id::text = $1 RETURNING `+channelColumns, id, name, receives, enabled)
		if err != nil {
			return err
		}
		if c, err = pgx.CollectExactlyOneRow(rows, channelRow); err != nil {
			return missing(err)
		}
		if !enabled {
			if err := dropWaiting(ctx, tx, id); err != nil {
				return err
			}
		}
		return s.log.Append(ctx, tx, event(p.Actor(), "alert.channel_changed", audit.Success, "alert_channel", id,
			map[string]any{"name": name, "receives": receives, "enabled": enabled}))
	})
	if store.IsUnique(err) {
		return c, auth.Invalid("Another channel has this name.")
	}
	return c, err
}

// dropWaiting removes what was not sent yet. The alerts in it count as not
// sent, so they are due again if the channel is turned back on.
func dropWaiting(ctx context.Context, tx pgx.Tx, channelID string) error {
	_, err := tx.Exec(ctx, `DELETE FROM alert_messages WHERE channel_id::text = $1 AND status IN ('waiting', 'sending')`, channelID)
	return err
}

// DeleteChannel removes a channel. The history of what it was sent stays.
func (s *Service) DeleteChannel(ctx context.Context, p *auth.Principal, id string) error {
	return s.db.InTenant(ctx, p.Tenant, func(tx pgx.Tx) error {
		if err := dropWaiting(ctx, tx, id); err != nil {
			return err
		}
		var name, label string
		if err := tx.QueryRow(ctx, `DELETE FROM alert_channels WHERE id::text = $1 RETURNING name, label`, id).Scan(&name, &label); err != nil {
			return missing(err)
		}
		return s.log.Append(ctx, tx, event(p.Actor(), "alert.channel_removed", audit.Success, "alert_channel", id, map[string]any{"name": name, "address": label}))
	})
}

func missing(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.ErrNotFound
	}
	return err
}

// ErrTestWaiting means that a test message of the channel is still under way.
var ErrTestWaiting = errors.New("A test message to this channel is already under way.")

// TestChannel queues a test message. Its result appears among the messages.
func (s *Service) TestChannel(ctx context.Context, p *auth.Principal, id string) (m Message, err error) {
	err = s.db.InTenant(ctx, p.Tenant, func(tx pgx.Tx) error {
		var message string
		if err := tx.QueryRow(ctx, `INSERT INTO alert_messages (channel_id, channel_name, channel_kind, kind, created_at, next_attempt_at)
			SELECT id, name, kind, 'test', now(), now() FROM alert_channels WHERE id::text = $1 RETURNING id::text`, id).Scan(&message); err != nil {
			return missing(err)
		}
		rows, err := tx.Query(ctx, selectMessages+`WHERE m.id = $1`, message)
		if err != nil {
			return err
		}
		if m, err = pgx.CollectExactlyOneRow(rows, messageRow); err != nil {
			return err
		}
		return s.log.Append(ctx, tx, event(p.Actor(), "alert.test_requested", audit.Success, "alert_channel", id, map[string]any{"message_id": message, "name": m.ChannelName}))
	})
	if store.IsUnique(err) {
		return m, ErrTestWaiting
	}
	return m, err
}

const selectMessages = `SELECT m.id::text, m.channel_id::text, m.channel_name, m.channel_kind, m.kind, m.status, m.created_at, m.finished_at,
	CASE m.status WHEN 'waiting' THEN m.next_attempt_at END, m.failures, m.problem, i.alerts, i.escalated
	FROM alert_messages m CROSS JOIN LATERAL (SELECT count(*) AS alerts, count(*) FILTER (WHERE escalation > 0) AS escalated
		FROM alert_message_items WHERE message_id = m.id) i `

func messageRow(row pgx.CollectableRow) (m Message, err error) {
	return m, row.Scan(&m.ID, &m.ChannelID, &m.ChannelName, &m.ChannelKind, &m.Kind, &m.Status, &m.CreatedAt, &m.FinishedAt,
		&m.NextAttemptAt, &m.Failures, &m.Problem, &m.Alerts, &m.Escalated)
}

// Messages lists what was sent, newest first.
func (s *Service) Messages(ctx context.Context, tenant string, limit, offset int) (list []Message, err error) {
	err = s.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, selectMessages+`ORDER BY m.created_at DESC, m.id LIMIT $1 OFFSET $2`, limit, offset)
		if err != nil {
			return err
		}
		list, err = pgx.CollectRows(rows, messageRow)
		return err
	})
	return list, err
}

// newer finds a longer-lasting credential of the same kind. It is a fact about
// the inventory and never a reason to stay silent.
const newer = `EXISTS (SELECT 1 FROM credentials o JOIN applications p ON p.id = o.application_id AND p.kind <> 'vault'
	JOIN credentials n ON n.application_id = o.application_id AND n.kind = o.kind
	WHERE a.kind = 'credential_expiry' AND o.id = a.subject_id AND n.missing_since IS NULL AND n.expires_at > o.expires_at)`

const selectAlerts = `SELECT a.id::text, a.kind, a.subject, a.connection_id::text, a.connection_name, a.demonstration,
	CASE a.kind WHEN 'credential_expiry' THEN a.subject_id::text END, a.credential_kind, a.credential_name, a.expires_at, a.detail,
	a.critical_since IS NOT NULL, a.escalations, ` + newer + `, a.opened_at, a.acknowledged_at, u.display_name, a.resolved_at, a.resolution
	FROM alerts a LEFT JOIN users u ON u.id = a.acknowledged_by `

func alertRow(row pgx.CollectableRow) (a Alert, err error) {
	return a, row.Scan(&a.ID, &a.Kind, &a.Subject, &a.ConnectionID, &a.ConnectionName, &a.Demonstration,
		&a.CredentialID, &a.CredentialKind, &a.CredentialName, &a.ExpiresAt, &a.Detail,
		&a.Critical, &a.Escalations, &a.NewerExists, &a.OpenedAt, &a.AcknowledgedAt, &a.AcknowledgedBy, &a.ResolvedAt, &a.Resolution)
}

// List returns open alerts, most urgent first, or resolved ones, newest first,
// and how many there are in all.
func (s *Service) List(ctx context.Context, tenant string, resolved bool, limit, offset int) (list []Alert, total int, err error) {
	where, order := `WHERE a.resolved_at IS NULL `, `ORDER BY a.critical_since IS NULL, a.acknowledged_at IS NOT NULL, a.kind = 'credential_expiry', a.expires_at, a.id `
	if resolved {
		where, order = `WHERE a.resolved_at IS NOT NULL `, `ORDER BY a.resolved_at DESC, a.id `
	}
	err = s.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM alerts a `+where).Scan(&total); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, selectAlerts+where+order+`LIMIT $1 OFFSET $2`, limit, offset)
		if err != nil {
			return err
		}
		list, err = pgx.CollectRows(rows, alertRow)
		return err
	})
	return list, total, err
}

// Acknowledge records that a person takes care of an alert. It stops
// escalating until the next threshold, or expiry, makes it urgent again.
func (s *Service) Acknowledge(ctx context.Context, p *auth.Principal, id string) error {
	return s.db.InTenant(ctx, p.Tenant, func(tx pgx.Tx) error {
		var open, done bool
		var expires *time.Time
		var kind string
		err := tx.QueryRow(ctx, `SELECT resolved_at IS NULL, acknowledged_at IS NOT NULL, kind, expires_at FROM alerts WHERE id::text = $1 FOR UPDATE`, id).Scan(&open, &done, &kind, &expires)
		if err != nil {
			return missing(err)
		}
		if !open || done {
			return nil // over, or a colleague was faster
		}
		if _, err := tx.Exec(ctx, `UPDATE alerts SET acknowledged_at = now(), acknowledged_by = $2 WHERE id::text = $1`, id, p.User.ID); err != nil {
			return err
		}
		return s.log.Append(ctx, tx, event(p.Actor(), "alert.acknowledged", audit.Success, "alert", id, map[string]any{"kind": kind, "expires_at": expires}))
	})
}
