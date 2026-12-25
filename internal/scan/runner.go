package scan

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/connection"
	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/store"
)

const (
	workers   = 2 // scans that run at once
	pollEvery = 2 * time.Second
	// retryAfter is the pause after the queue itself could not be read.
	retryAfter = 15 * time.Second
	// maxDuration ends a scan that hangs.
	maxDuration = time.Hour
	// A running scan shows that it is alive this often, and is given up after
	// staleAfter without a sign. finishWithin must stay well below staleAfter.
	beatEvery    = 20 * time.Second
	staleAfter   = 5 * time.Minute
	finishWithin = 2 * time.Minute
)

// MaxGaps is how many gaps a scan keeps. Counts.Gaps has the full number.
const MaxGaps = 100

const (
	problemStale    = "The scan stopped without finishing, probably because Keyphoenix stopped. Start it again."
	problemShutdown = "Keyphoenix was shut down during the scan. Start it again."
	problemTimeout  = "The scan took longer than an hour and was stopped."
	problemSave     = "Keyphoenix could not save what it read. The server's log has the details."
	problemUnknown  = "The scan stopped because of an unexpected error. The server's log has the details."
)

// errGone means that the scan no longer belongs to this runner: its connection
// was removed, or it was given up as stale.
var errGone = errors.New("the scan was removed or given up")

// Runner carries out queued scans. Several may work on one database.
type Runner struct {
	db          *store.DB
	log         *audit.Log
	registry    *connector.Registry
	connections *connection.Service
	limit       time.Duration
	beat        time.Duration
}

// NewRunner returns a Runner.
func NewRunner(db *store.DB, log *audit.Log, registry *connector.Registry, connections *connection.Service) *Runner {
	return &Runner{db: db, log: log, registry: registry, connections: connections, limit: maxDuration, beat: beatEvery}
}

// Run carries out scans until ctx ends. It returns once the scans it was
// running are recorded as stopped, so close the database only after that.
func (r *Runner) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for ctx.Err() == nil {
				ran, err := r.RunNext(ctx)
				pause := pollEvery
				if err != nil && ctx.Err() == nil {
					slog.Error("scan runner failed", "error", err)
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
	// first: no earlier scan got to its end, so everything is new and only
	// counted, not written to the audit log one by one.
	first bool
}

// RunNext carries out one waiting scan. It reports whether there was one. Its
// error is about the queue; a scan that fails is recorded as failed.
func (r *Runner) RunNext(ctx context.Context) (bool, error) {
	tenants, err := r.db.Tenants(ctx)
	if err != nil {
		return false, err
	}
	for _, tenant := range tenants {
		j, err := r.claim(ctx, tenant)
		if err != nil {
			return false, err
		}
		if j != nil {
			return true, r.run(ctx, *j)
		}
	}
	return false, nil
}

// claim gives up scans whose runner died and takes the oldest waiting one.
func (r *Runner) claim(ctx context.Context, tenant string) (j *job, err error) {
	err = r.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `UPDATE scans SET status = 'failed', finished_at = now(), heartbeat_at = NULL, problem = $1
			WHERE status = 'running' AND heartbeat_at < now() - make_interval(secs => $2) RETURNING id::text, connection_id::text`,
			problemStale, staleAfter.Seconds())
		if err != nil {
			return err
		}
		stale, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (x job, err error) { return x, row.Scan(&x.id, &x.connectionID) })
		if err != nil {
			return err
		}
		next := job{tenant: tenant}
		err = tx.QueryRow(ctx, `UPDATE scans s SET status = 'running', started_at = now(), heartbeat_at = now()
			WHERE id = (SELECT id FROM scans WHERE status = 'queued' ORDER BY requested_at LIMIT 1 FOR UPDATE SKIP LOCKED)
			RETURNING id::text, connection_id::text, NOT EXISTS (
				SELECT 1 FROM scans e WHERE e.connection_id = s.connection_id AND e.status IN ('completed', 'partial'))`).
			Scan(&next.id, &next.connectionID, &next.first)
		if err == nil {
			j = &next
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		for _, x := range stale {
			if err := r.log.Append(ctx, tx, event("scan.finished", audit.Failure, audit.System, x.id,
				map[string]any{"connection_id": x.connectionID, "status": Failed, "problem": problemStale})); err != nil {
				return err
			}
		}
		return nil
	})
	return j, err
}

// run carries out a claimed scan and records how it ended.
func (r *Runner) run(ctx context.Context, j job) error {
	scanCtx, cancel := context.WithTimeout(ctx, r.limit)
	defer cancel()
	stopBeat := r.keepAlive(scanCtx, cancel, j)
	w := &writer{db: r.db, log: r.log, job: j}
	gaps, err := r.discover(scanCtx, j, w)
	stopBeat()

	problem := ""
	var failure *connector.Failure
	switch {
	case errors.Is(w.err, errGone):
		slog.Info("scan dropped", "scan", j.id, "reason", errGone)
		return nil
	case ctx.Err() != nil:
		problem = problemShutdown
	case errors.Is(scanCtx.Err(), context.DeadlineExceeded):
		problem = problemTimeout
	case scanCtx.Err() != nil: // keepAlive found that the scan is gone
		slog.Info("scan dropped", "scan", j.id, "reason", errGone)
		return nil
	case w.err != nil:
		problem = problemSave
	case errors.As(err, &failure):
		problem = clean(failure.Reason)
	case err != nil:
		problem = problemUnknown
	}
	if problem != "" {
		slog.Error("scan failed", "scan", j.id, "connection", j.connectionID, "error", errors.Join(err, w.err))
	}
	// Record the end even if the server is shutting down.
	endCtx, cancelEnd := context.WithTimeout(context.WithoutCancel(ctx), finishWithin)
	defer cancelEnd()
	err = w.finish(endCtx, problem, gaps)
	if err != nil && !errors.Is(err, errGone) && problem == "" {
		// The results could not be completed. Say so rather than leave the scan running.
		slog.Error("scan failed", "scan", j.id, "connection", j.connectionID, "error", err)
		err = w.finish(endCtx, problemSave, gaps)
	}
	if errors.Is(err, errGone) {
		return nil
	}
	return err
}

func (r *Runner) discover(ctx context.Context, j job, w *writer) (gaps []connector.Gap, err error) {
	defer func() {
		if v := recover(); v != nil {
			// The value may contain provider data, so only its presence is logged.
			err = errors.New("the connector crashed")
		}
	}()
	id, target, err := r.connections.ForScan(ctx, j.tenant, j.connectionID)
	if err != nil {
		return nil, err
	}
	gaps, err = r.registry.Discover(ctx, id, target, func(a connector.Application) error { return w.add(ctx, a) })
	// What was read before a failure is true, so save it.
	w.flush(ctx)
	return gaps, err
}

// keepAlive renews the scan's heartbeat, also while the provider is slow to
// answer. It cancels the scan if the row is gone or was given up.
func (r *Runner) keepAlive(ctx context.Context, cancel context.CancelFunc, j job) (stop func()) {
	ctx, end := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(r.beat):
			}
			err := r.db.InTenant(ctx, j.tenant, func(tx pgx.Tx) error { return hold(ctx, tx, j) })
			if errors.Is(err, errGone) {
				cancel()
				return
			}
			// Any other error may pass. If it does not, saving fails too.
		}
	}()
	return func() { end(); <-done }
}

// hold locks the scan for this transaction, renews its heartbeat, and fails
// with errGone if it is no longer running. The connection comes first, in the
// order in which removing it takes the same locks.
func hold(ctx context.Context, tx pgx.Tx, j job) error {
	if _, err := tx.Exec(ctx, `SELECT 1 FROM connections WHERE id = $1 FOR KEY SHARE`, j.connectionID); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE scans SET heartbeat_at = now() WHERE id = $1 AND status = 'running'`, j.id)
	if err == nil && tag.RowsAffected() == 0 {
		return errGone
	}
	return err
}
