package alert

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/smtp"
	"net/textproto"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/config"
	"github.com/tkingovr/keyphoenix/internal/netguard"
)

const (
	sendTimeout = time.Minute
	// A message still being sent after this has lost its worker. It is sent
	// again with the same ID: a repeated warning is better than a lost one.
	sendingStale = 5 * time.Minute
)

// waits are the pauses after the first, second and later failures. A message
// is never given up: while it waits, new alerts for its channel gather.
var waits = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, 4 * time.Hour}

// sender delivers one message.
type sender struct {
	delivery config.Alerts
	link     string // Keyphoenix's public address
	client   func(host string) *http.Client
	roots    *x509.CertPool // for the mail server; nil for the system's
}

func newSender(delivery config.Alerts, link string) sender {
	return sender{delivery: delivery, link: link,
		client: func(host string) *http.Client { return netguard.ClientWith(delivery.InsideHosts, host) }}
}

func (s sender) from() string {
	if s.delivery.Mail == nil {
		return ""
	}
	return s.delivery.Mail.From
}

// problem is a reason that people may see. It never contains the address of a
// webhook or what the other side answered.
type problem string

func (p problem) Error() string { return string(p) }

const problemUnknown = "Keyphoenix could not send the message. The worker's log has the details."

type outgoing struct {
	tenant, id, channelID, channelName, channelKind string
	kind                                            string
	failures                                        int
	target, signing                                 []byte
	alerts                                          []Alert
}

// SendNext sends one waiting message and reports whether there was one. Its
// error is about the queue; a message that fails is recorded.
func (w *Worker) SendNext(ctx context.Context) (bool, error) {
	tenants, err := w.db.Tenants(ctx)
	if err != nil {
		return false, err
	}
	for _, tenant := range tenants {
		m, err := w.claim(ctx, tenant)
		if err != nil {
			return false, err
		}
		if m == nil {
			continue
		}
		if m.kind == "alerts" && len(m.alerts) == 0 {
			// Everything in it was settled while it waited.
			return true, w.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `DELETE FROM alert_messages WHERE id = $1`, m.id)
				return err
			})
		}
		return true, w.record(ctx, m, w.send(ctx, m))
	}
	return false, nil
}

func (w *Worker) claim(ctx context.Context, tenant string) (m *outgoing, err error) {
	err = w.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		x := outgoing{tenant: tenant}
		err := tx.QueryRow(ctx, `UPDATE alert_messages m SET status = 'sending', started_at = $1 FROM alert_channels h
			WHERE h.id = m.channel_id AND m.id = (SELECT id FROM alert_messages
				WHERE (status = 'waiting' AND next_attempt_at <= $1) OR (status = 'sending' AND started_at < $1::timestamptz - make_interval(secs => $2))
				ORDER BY next_attempt_at LIMIT 1 FOR UPDATE SKIP LOCKED)
			RETURNING m.id::text, h.id::text, h.name, h.kind, m.kind, m.failures, h.target, h.signing`, w.now().UTC(), sendingStale.Seconds()).
			Scan(&x.id, &x.channelID, &x.channelName, &x.channelKind, &x.kind, &x.failures, &x.target, &x.signing)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, selectAlerts+`JOIN alert_message_items i ON i.alert_id = a.id
			WHERE i.message_id = $1 AND a.resolved_at IS NULL ORDER BY a.critical_since IS NULL, a.expires_at, a.id`, x.id)
		if err != nil {
			return err
		}
		x.alerts, err = pgx.CollectRows(rows, alertRow)
		m = &x
		return err
	})
	return m, err
}

func (w *Worker) send(ctx context.Context, m *outgoing) (err error) {
	defer func() {
		if v := recover(); v != nil {
			err = errors.New("sending crashed") // the value may contain provider data
		}
	}()
	target, err := w.box.Open(m.target, channelContext("target", m.tenant, m.channelID))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	if m.channelKind == "email" {
		return w.sender.email(ctx, m, string(target), w.now())
	}
	key, err := w.box.Open(m.signing, channelContext("signing", m.tenant, m.channelID))
	if err != nil {
		return err
	}
	return w.sender.webhook(ctx, m, string(target), key, w.now())
}

// record saves how sending went, also while the worker is shutting down.
func (w *Worker) record(ctx context.Context, m *outgoing, failure error) error {
	stopping := ctx.Err() != nil && failure != nil
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	now := w.now().UTC()
	details := map[string]any{"channel_id": m.channelID, "channel": m.channelName, "kind": m.kind, "alerts": len(m.alerts)}
	return w.db.InTenant(ctx, m.tenant, func(tx pgx.Tx) error {
		if stopping { // not the channel's fault: try again after the restart
			_, err := tx.Exec(ctx, `UPDATE alert_messages SET status = 'waiting' WHERE id = $1 AND status = 'sending'`, m.id)
			return err
		}
		status, finished, next, outcome := "sent", &now, now, audit.Success
		var text *string
		if failure != nil {
			shown := problemUnknown
			var p problem
			if errors.As(failure, &p) {
				shown = string(p)
			}
			slog.Error("alert message failed", "message", m.id, "channel", m.channelID, "error", failure)
			text, outcome = &shown, audit.Failure
			details["problem"] = shown
			if status = "failed"; m.kind != "test" {
				status, finished = "waiting", nil
				next = now.Add(waits[min(m.failures, len(waits)-1)])
			}
			m.failures++
		}
		tag, err := tx.Exec(ctx, `UPDATE alert_messages SET status = $2, finished_at = $3, next_attempt_at = $4, failures = $5, problem = $6 WHERE id = $1 AND status = 'sending'`,
			m.id, status, finished, next, m.failures, text)
		if err != nil || tag.RowsAffected() == 0 && failure != nil {
			return err // the channel was turned off or removed meanwhile
		}
		return w.log.Append(ctx, tx, event(audit.System, "alert.message_sent", outcome, "alert_message", m.id, details))
	})
}

// Webhooks follow the Standard Webhooks specification, so receivers can check
// signatures with an existing library: https://www.standardwebhooks.com
const secretPrefix = "whsec_"

func secretText(key []byte) string { return secretPrefix + base64.StdEncoding.EncodeToString(key) }

func sign(key []byte, id string, at int64, body []byte) string {
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "%s.%d.", id, at)
	mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func (s sender) webhook(ctx context.Context, m *outgoing, target string, key []byte, now time.Time) error {
	u, err := url.Parse(target)
	if err != nil {
		return errors.New("the stored webhook address cannot be read")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if port != "443" && !slices.Contains(s.delivery.InsideHosts, net.JoinHostPort(u.Hostname(), port)) {
		return problem("Webhooks may use only port 443. The operator can allow another one with KEYPHOENIX_WEBHOOK_INSIDE_HOSTS.")
	}
	body, err := json.Marshal(s.payload(m, now))
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return errors.New("the stored webhook address cannot be used")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Keyphoenix")
	req.Header.Set("webhook-id", m.id)
	req.Header.Set("webhook-timestamp", strconv.FormatInt(now.Unix(), 10))
	req.Header.Set("webhook-signature", sign(key, m.id, now.Unix(), body))
	client := s.client(u.Host)
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return webhookProblem(err)
	}
	// The answer is not read: it could come from anywhere.
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return problem(fmt.Sprintf("The receiver answered with status %d.", resp.StatusCode))
	}
	return nil
}

func webhookProblem(err error) error {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	switch {
	case errors.Is(err, netguard.ErrInside):
		return problem("The address leads into a private network, so Keyphoenix did not connect. The operator can allow it with KEYPHOENIX_WEBHOOK_INSIDE_HOSTS.")
	case errors.Is(err, netguard.ErrRedirect):
		return problem("The receiver redirects to another address. Enter the final address instead.")
	case errors.As(err, &cert):
		return problem("The receiver's certificate is not valid for this address.")
	case errors.As(err, &dns):
		return problem("The receiver's name could not be found.")
	case timedOut(err):
		return problem("The receiver did not answer in time.")
	}
	// The error's text contains the address, which can be a secret.
	return problem("Keyphoenix could not connect to the receiver.")
}

func timedOut(err error) bool {
	var n net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &n) && n.Timeout()
}

func (s sender) email(ctx context.Context, m *outgoing, to string, now time.Time) error {
	server := s.delivery.Mail
	if server == nil {
		return problem("No mail server is set up. The operator does that with the KEYPHOENIX_SMTP settings.")
	}
	message, err := s.compose(m, server.From, to, now)
	if err != nil {
		return err
	}
	c, err := netguard.Mail(ctx, server.Address, server.ImplicitTLS, s.roots, sendTimeout)
	if err != nil {
		return mailProblem("connect to the mail server", err)
	}
	defer c.Close()
	if server.Username != "" {
		host, _, _ := net.SplitHostPort(server.Address)
		if ok, methods := c.Extension("AUTH"); !ok || !slices.Contains(strings.Fields(methods), "PLAIN") {
			return problem("The mail server does not accept a username and password.")
		}
		if err := c.Auth(smtp.PlainAuth("", server.Username, server.Password, host)); err != nil {
			return mailProblem("sign in to the mail server", err)
		}
	}
	if err := c.Mail(server.From); err != nil {
		return mailProblem("send from the configured address", err)
	}
	if err := c.Rcpt(to); err != nil {
		return mailProblem("send to this recipient", err)
	}
	body, err := c.Data()
	if err != nil {
		return mailProblem("send the message", err)
	}
	if _, err := body.Write(message); err != nil {
		return mailProblem("send the message", err)
	}
	if err := body.Close(); err != nil {
		return mailProblem("send the message", err)
	}
	_ = c.Quit() // the server has accepted the message, so this no longer matters
	return nil
}

func mailProblem(doing string, err error) error {
	var reply *textproto.Error
	var cert *tls.CertificateVerificationError
	var dns *net.DNSError
	switch {
	case errors.Is(err, netguard.ErrNoTLS):
		return problem("The mail server offers no encryption, so nothing was sent.")
	case errors.As(err, &cert):
		return problem("The mail server's certificate is not valid, so nothing was sent.")
	case errors.As(err, &dns):
		return problem("The mail server's name could not be found.")
	case errors.As(err, &reply):
		return problem(fmt.Sprintf("Keyphoenix could not %s: the mail server answered with code %d.", doing, reply.Code))
	case timedOut(err):
		return problem("The mail server did not answer in time.")
	}
	return problem("Keyphoenix could not " + doing + ".")
}
