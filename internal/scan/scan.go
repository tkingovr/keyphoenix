// Package scan runs discovery and saves what it finds to the inventory.
//
// Service asks for scans and lists them. Runner carries them out. They share
// only the scans table, so that the runner, which needs the keys that sign in
// to providers, can live in another process than the web server.
package scan

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/auth"
	"github.com/tkingovr/keyphoenix/internal/connection"
	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/store"
)

// Status says how far a scan has come.
type Status string

// Statuses.
const (
	Queued    Status = "queued"
	Running   Status = "running"
	Completed Status = "completed" // read everything; the only one that marks records as missing
	Partial   Status = "partial"   // could not read everything; Gaps says what
	Failed    Status = "failed"    // stopped early; what it had read is saved
)

// Counts sums up a scan. New, Changed, Returned and Missing count credentials.
type Counts struct {
	Applications int `json:"applications"`
	Credentials  int `json:"credentials"`
	New          int `json:"new"`
	Changed      int `json:"changed"`
	Returned     int `json:"returned"` // were missing and are back
	Missing      int `json:"missing"`  // newly missing
	Gaps         int `json:"gaps"`     // all of them, also those beyond MaxGaps
}

// Scan is one run of a connection's discovery.
type Scan struct {
	ID           string          `json:"id"`
	ConnectionID string          `json:"connection_id"`
	Status       Status          `json:"status"`
	RequestedAt  time.Time       `json:"requested_at"`
	StartedAt    *time.Time      `json:"started_at"`
	FinishedAt   *time.Time      `json:"finished_at"`
	Problem      *string         `json:"problem"` // why it failed
	Gaps         []connector.Gap `json:"gaps"`
	Counts       Counts          `json:"counts"`
}

// ErrActive means that the connection already has a scan waiting or running.
var ErrActive = errors.New("A scan of this connection is already waiting or running.")

// Service asks for scans and lists them.
type Service struct {
	db       *store.DB
	log      *audit.Log
	registry *connector.Registry
}

// New returns a Service.
func New(db *store.DB, log *audit.Log, registry *connector.Registry) *Service {
	return &Service{db, log, registry}
}

const columns = `id::text, connection_id::text, status, requested_at, started_at, finished_at, problem, gaps, counts`

func scanRow(row pgx.CollectableRow) (s Scan, err error) {
	return s, row.Scan(&s.ID, &s.ConnectionID, &s.Status, &s.RequestedAt, &s.StartedAt, &s.FinishedAt, &s.Problem, &s.Gaps, &s.Counts)
}

// Request queues a scan. A scheduler passes audit.System as the actor. It
// returns ErrActive if one is already waiting or running.
func (s *Service) Request(ctx context.Context, tenant string, actor audit.Actor, connectionID string) (out Scan, err error) {
	err = s.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		var id, connectorID, name string
		err := tx.QueryRow(ctx, `SELECT id::text, connector, name FROM connections WHERE id::text = $1 FOR KEY SHARE`, connectionID).Scan(&id, &connectorID, &name)
		if errors.Is(err, pgx.ErrNoRows) {
			return connection.ErrNotFound
		} else if err != nil {
			return err
		}
		if !s.registry.CanDiscover(connectorID) {
			return auth.Invalid("Keyphoenix cannot scan this kind of connection yet.")
		}
		rows, err := tx.Query(ctx, `INSERT INTO scans (connection_id) VALUES ($1) RETURNING `+columns, id)
		if err != nil {
			return err
		}
		if out, err = pgx.CollectExactlyOneRow(rows, scanRow); err != nil {
			return err
		}
		return s.log.Append(ctx, tx, event("scan.requested", audit.Success, actor, out.ID, map[string]any{"connection_id": id, "connection": name}))
	})
	if store.IsUnique(err) {
		return Scan{}, ErrActive
	}
	return out, err
}

// List returns a connection's scans, newest first.
func (s *Service) List(ctx context.Context, tenant, connectionID string, limit int) (list []Scan, err error) {
	err = s.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM connections WHERE id::text = $1)`, connectionID).Scan(&exists); err != nil {
			return err
		} else if !exists {
			return connection.ErrNotFound
		}
		rows, err := tx.Query(ctx, `SELECT `+columns+` FROM scans WHERE connection_id = $1 ORDER BY requested_at DESC LIMIT $2`, connectionID, limit)
		if err != nil {
			return err
		}
		list, err = pgx.CollectRows(rows, scanRow)
		return err
	})
	return list, err
}

func event(action, outcome string, actor audit.Actor, id string, details map[string]any) audit.Event {
	return audit.Event{Category: "discovery", Action: action, Outcome: outcome, Actor: actor, TargetType: "scan", TargetID: id, Details: details}
}
