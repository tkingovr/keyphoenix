package connection

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/auth"
	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/secretbox"
	"github.com/tkingovr/keyphoenix/internal/selfcert"
	"github.com/tkingovr/keyphoenix/internal/store"
)

const (
	workers = 4 // jobs that run at once
	// CheckTimeout bounds one test of a connection.
	CheckTimeout = 90 * time.Second
	// A job still running after this has lost its worker.
	staleAfter = 3 * time.Minute
	// retryAfter is the pause after the queue itself could not be read.
	retryAfter = 15 * time.Second
)

const (
	problemStale    = "The worker stopped before it was done. Try again."
	problemShutdown = "The worker was shut down before it was done. Try again."
	problemUnknown  = "Something went wrong in the worker. Its log has the details."
)

// Worker does what needs a connection's private key: it creates certificates,
// tests connections and prepares scans. It is the only part of Keyphoenix that
// can decrypt those keys, and belongs in a process that takes no requests from
// the network.
type Worker struct {
	s    *Service
	box  *secretbox.Box
	Poll time.Duration // pause between looks at an empty queue
}

// NewWorker returns a Worker. keys encrypts the connections' private keys.
func NewWorker(db *store.DB, log *audit.Log, keys *secretbox.Keyring, registry *connector.Registry) (*Worker, error) {
	box, err := secretbox.New(keys)
	if err != nil {
		return nil, err
	}
	return &Worker{New(db, log, registry), box, 500 * time.Millisecond}, nil
}

// Run does queued jobs until ctx ends. Close the database only after it returns.
func (w *Worker) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for ctx.Err() == nil {
				ran, err := w.RunNext(ctx)
				pause := w.Poll
				if err != nil && ctx.Err() == nil {
					slog.Error("connection worker failed", "error", err)
					pause = retryAfter
				} else if ran {
					continue
				}
				select {
				case <-ctx.Done():
				case <-time.After(pause):
				}
			}
		})
	}
	wg.Wait()
}

type job struct {
	tenant, id, connectionID string
	kind                     string
}

// RunNext does one waiting job and reports whether there was one.
func (w *Worker) RunNext(ctx context.Context) (bool, error) {
	tenants, err := w.s.db.Tenants(ctx)
	if err != nil {
		return false, err
	}
	for _, tenant := range tenants {
		j, err := w.claim(ctx, tenant)
		if err != nil {
			return false, err
		}
		if j != nil {
			return true, w.do(ctx, *j)
		}
	}
	return false, nil
}

// claim gives up jobs whose worker died and takes the oldest waiting one.
func (w *Worker) claim(ctx context.Context, tenant string) (j *job, err error) {
	err = w.s.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE connection_jobs SET finished_at = now(), problem = $1
			WHERE finished_at IS NULL AND started_at < now() - make_interval(secs => $2)`, problemStale, staleAfter.Seconds()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM connection_jobs WHERE finished_at < now() - interval '1 day'`); err != nil {
			return err
		}
		next := job{tenant: tenant}
		err := tx.QueryRow(ctx, `UPDATE connection_jobs SET started_at = now()
			WHERE id = (SELECT id FROM connection_jobs WHERE started_at IS NULL ORDER BY requested_at LIMIT 1 FOR UPDATE SKIP LOCKED)
			RETURNING id::text, connection_id::text, kind`).Scan(&next.id, &next.connectionID, &next.kind)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		j = &next
		return err
	})
	return j, err
}

// outcome is what a job leads to. save runs in the transaction that marks the
// job as done, so that the two cannot disagree.
type outcome struct {
	problem string
	save    func(tx pgx.Tx) error
}

// do carries out a job and records how it ended.
func (w *Worker) do(ctx context.Context, j job) error {
	out, err := w.perform(ctx, j)
	if ctx.Err() != nil {
		out, err = outcome{problem: problemShutdown}, nil
	}
	endCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err == nil {
		err = w.finish(endCtx, j, out)
	}
	if err == nil {
		return nil
	}
	var input *auth.InputError
	out = outcome{problem: problemUnknown}
	if errors.As(err, &input) {
		out.problem = input.Error()
	} else {
		slog.Error("connection job failed", "job", j.id, "kind", j.kind, "connection", j.connectionID, "error", err)
	}
	return w.finish(endCtx, j, out)
}

func (w *Worker) finish(ctx context.Context, j job, out outcome) error {
	return w.s.db.InTenant(ctx, j.tenant, func(tx pgx.Tx) error {
		// The connection first, in the order in which removing it takes the locks.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM connections WHERE id = $1 FOR KEY SHARE`, j.connectionID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE connection_jobs SET finished_at = now(), problem = NULLIF($2, '') WHERE id = $1 AND finished_at IS NULL`, j.id, out.problem)
		if err != nil || tag.RowsAffected() == 0 {
			return err // the connection was removed or the job given up: save nothing
		}
		if out.save == nil {
			return nil
		}
		return out.save(tx)
	})
}

func (w *Worker) perform(ctx context.Context, j job) (out outcome, err error) {
	defer func() {
		if v := recover(); v != nil {
			// The value may contain provider data, so only its presence is logged.
			err = errors.New("the job crashed")
		}
	}()
	switch j.kind {
	case jobFirstCertificate:
		return w.certificate(ctx, j, "active")
	case jobNewCertificate:
		return w.certificate(ctx, j, "pending")
	case jobCheck:
		return w.check(ctx, j)
	case jobActivate:
		return w.activate(ctx, j)
	}
	return out, errors.New("unknown kind of job")
}

func (w *Worker) event(j job, action, result string, details map[string]any) audit.Event {
	details["job_id"] = j.id
	return event(audit.System, action, result, j.connectionID, details)
}

// keyContext ties an encrypted key to its place, so it cannot be moved to
// another record.
func keyContext(tenant, connectionID, thumbprint string) string {
	return "connection_certificates.private_key/" + tenant + "/" + connectionID + "/" + thumbprint
}

func (w *Worker) certificate(ctx context.Context, j job, state string) (out outcome, err error) {
	identity, err := selfcert.New("Keyphoenix read access", time.Now())
	if err != nil {
		return out, err
	}
	key, err := x509.MarshalPKCS8PrivateKey(identity.Key)
	if err != nil {
		return out, err
	}
	thumbprint := selfcert.Thumbprint(identity.Certificate)
	sealed := w.box.Seal(key, keyContext(j.tenant, j.connectionID, thumbprint))
	clear(key)
	ctx = context.WithoutCancel(ctx)
	out.save = func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO connection_certificates (connection_id, state, certificate, thumbprint, not_before, not_after, private_key)
			VALUES ($1, $2, $3, $4, $5, $6, $7)`, j.connectionID, state, identity.Certificate.Raw, thumbprint,
			identity.Certificate.NotBefore, identity.Certificate.NotAfter, sealed)
		if store.IsUnique(err) {
			return auth.Invalid(alreadyPending)
		} else if err != nil {
			return err
		}
		return w.s.log.Append(ctx, tx, w.event(j, "connection.certificate_created", audit.Success, map[string]any{"thumbprint": thumbprint, "state": state}))
	}
	return out, nil
}

func (w *Worker) check(ctx context.Context, j job) (out outcome, err error) {
	_, conn, t, err := w.target(ctx, j.tenant, j.connectionID, "active")
	if err != nil {
		return out, err
	}
	run := test(ctx, conn, t)
	out.save = w.recorder(ctx, j.connectionID, run, map[string]any{"job_id": j.id})
	return out, nil
}

func test(ctx context.Context, conn connector.Connector, t connector.Target) CheckRun {
	ctx, cancel := context.WithTimeout(ctx, CheckTimeout)
	defer cancel()
	checks := conn.Check(ctx, t)
	return CheckRun{Status: connector.Status(checks), Checks: checks}
}

// recorder returns a function that saves a test's result and its audit entry.
func (w *Worker) recorder(ctx context.Context, id string, run CheckRun, details map[string]any) func(pgx.Tx) error {
	ctx = context.WithoutCancel(ctx)
	return func(tx pgx.Tx) error {
		if err := saveRun(ctx, tx, id, run); err != nil {
			return err
		}
		return w.s.log.Append(ctx, tx, checkEvent(id, run, details))
	}
}

// activate switches to the pending certificate, but only after a successful
// sign-in with it. The old private key is then erased.
func (w *Worker) activate(ctx context.Context, j job) (out outcome, err error) {
	c, conn, t, err := w.target(ctx, j.tenant, j.connectionID, "pending")
	if err != nil {
		return out, err
	}
	run := test(ctx, conn, t)
	ctx = context.WithoutCancel(ctx)
	var thumbprint string
	for _, x := range c.Certificates {
		if x.State == "pending" {
			thumbprint = x.Thumbprint
		}
	}
	details := map[string]any{"thumbprint": thumbprint}
	if run.Status == "failed" {
		details["status"] = run.Status
		out.problem = strings.TrimSpace("The new certificate does not work yet, so the current one stays in use. " + firstProblem(run.Checks))
		out.save = func(tx pgx.Tx) error {
			return w.s.log.Append(ctx, tx, w.event(j, "connection.certificate_activated", audit.Failure, details))
		}
		return out, nil
	}
	out.save = func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE connection_certificates SET state = 'retired', private_key = NULL WHERE connection_id = $1 AND state = 'active'`, j.connectionID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE connection_certificates SET state = 'active' WHERE connection_id = $1 AND state = 'pending' AND thumbprint = $2`, j.connectionID, thumbprint)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return errors.New("the new certificate changed during its test")
		}
		if err := saveRun(ctx, tx, j.connectionID, run); err != nil {
			return err
		}
		return w.s.log.Append(ctx, tx, w.event(j, "connection.certificate_activated", audit.Success, details))
	}
	return out, nil
}

// target loads what a connector needs to reach the provider. state selects the
// active or the pending certificate.
func (w *Worker) target(ctx context.Context, tenant, id, state string) (c Connection, conn connector.Connector, t connector.Target, err error) {
	var sealed, der []byte
	var d connector.Descriptor
	err = w.s.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		if c, err = w.s.get(ctx, tx, id); err != nil {
			return err
		}
		if conn, d, err = w.s.describe(c.Connector); err != nil || !d.UsesCertificate {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT certificate, private_key FROM connection_certificates WHERE connection_id = $1 AND state = $2`, id, state).Scan(&der, &sealed)
		if errors.Is(err, pgx.ErrNoRows) {
			if state == "active" {
				return auth.Invalid("Keyphoenix is still creating this connection's certificate. Try again in a moment.")
			}
			return auth.Invalid("There is no new certificate to activate.")
		}
		return err
	})
	if err != nil {
		return c, nil, t, err
	}
	t.Config = c.Config
	if !d.UsesCertificate {
		return c, conn, t, nil
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return c, nil, t, err
	}
	raw, err := w.box.Open(sealed, keyContext(tenant, id, selfcert.Thumbprint(cert)))
	if err != nil {
		return c, nil, t, err
	}
	key, err := x509.ParsePKCS8PrivateKey(raw)
	if err != nil {
		return c, nil, t, errors.New("stored key cannot be read")
	}
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return c, nil, t, errors.New("stored key has an unexpected type")
	}
	t.Identity = &connector.Identity{Certificate: cert, Key: rsaKey}
	return c, conn, t, nil
}

// ForScan prepares a scan. It tests the connection first and keeps the result,
// so every scan notices lost permissions, and none runs with an identity that
// could change something at the provider. If the test fails, the error is a
// connector.Failure with the reason.
func (w *Worker) ForScan(ctx context.Context, tenant, id string) (connectorID string, t connector.Target, err error) {
	c, conn, t, err := w.target(ctx, tenant, id, "active")
	if err != nil {
		return "", t, err
	}
	run := test(ctx, conn, t)
	if err := ctx.Err(); err != nil {
		return "", t, err // the scan was stopped, which says nothing about the connection
	}
	if err := w.s.db.InTenant(ctx, tenant, w.recorder(ctx, id, run, map[string]any{})); err != nil {
		return "", t, err
	}
	if run.Status == "failed" {
		return "", t, &connector.Failure{Reason: strings.TrimSpace("The connection test failed, so nothing was read. " + firstProblem(run.Checks))}
	}
	return c.Connector, t, nil
}
