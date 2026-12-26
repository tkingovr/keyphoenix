package connection

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/auth"
	"github.com/tkingovr/keyphoenix/internal/store"
)

// Kinds of jobs for the worker.
const (
	jobFirstCertificate = "first_certificate"
	jobNewCertificate   = "new_certificate"
	jobCheck            = "check"
	jobActivate         = "activate"
)

const (
	claimWithin = 10 * time.Second
	lookEvery   = 100 * time.Millisecond
	// AskTimeout bounds a request that waits for the worker. The server's
	// write timeout must be longer.
	AskTimeout = claimWithin + CheckTimeout + 10*time.Second
)

func enqueue(ctx context.Context, tx pgx.Tx, connectionID, kind string) (id string, err error) {
	err = tx.QueryRow(ctx, `INSERT INTO connection_jobs (connection_id, kind) VALUES ($1, $2) RETURNING id::text`, connectionID, kind).Scan(&id)
	return id, err
}

// ask queues a job, records who asked, and waits until it is done.
func (s *Service) ask(ctx context.Context, p *auth.Principal, connectionID, kind, action string) error {
	var id string
	err := s.db.InTenant(ctx, p.Tenant, func(tx pgx.Tx) error {
		if _, err := s.get(ctx, tx, connectionID); err != nil {
			return err
		}
		var err error
		if id, err = enqueue(ctx, tx, connectionID, kind); err != nil {
			return err
		}
		return s.log.Append(ctx, tx, event(p.Actor(), action, audit.Success, connectionID, map[string]any{"job_id": id}))
	})
	if store.IsUnique(err) {
		return ErrBusy
	} else if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, AskTimeout)
	defer cancel()
	return s.wait(ctx, p.Tenant, id)
}

// wait returns once a job is done. If no worker takes the job, it is withdrawn,
// unless it is a connection's first certificate, which has to be made anyway.
func (s *Service) wait(ctx context.Context, tenant, id string) error {
	asked := time.Now()
	for {
		var started, finished bool
		var problem *string
		err := s.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
			err := tx.QueryRow(ctx, `SELECT started_at IS NOT NULL, finished_at IS NOT NULL, problem FROM connection_jobs WHERE id = $1`, id).
				Scan(&started, &finished, &problem)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound // the connection was removed
			}
			return err
		})
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			return ErrWorker
		case err != nil:
			return err
		case finished && problem != nil:
			return auth.Invalid(*problem)
		case finished:
			return nil
		case !started && time.Since(asked) > s.patience:
			var withdrawn bool
			err := s.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
				tag, err := tx.Exec(ctx, `DELETE FROM connection_jobs WHERE id = $1 AND started_at IS NULL AND kind <> $2`, id, jobFirstCertificate)
				withdrawn = tag.RowsAffected() == 1
				return err
			})
			if err != nil {
				return err
			}
			if withdrawn {
				return ErrWorker
			}
		}
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return ErrWorker
			}
			return ctx.Err()
		case <-time.After(lookEvery):
		}
	}
}
