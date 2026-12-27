// Package connection manages configured links to identity providers and
// Keyphoenix's own sign-in certificates for them.
package connection

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/auth"
	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/selfcert"
	"github.com/tkingovr/keyphoenix/internal/store"
)

// Errors that callers turn into specific answers.
var (
	ErrNotFound = errors.New("Not found.")
	ErrBusy     = errors.New("Keyphoenix is still working on this connection. If that lasts more than a few minutes, check that the worker is running.")
	ErrWorker   = errors.New("The Keyphoenix worker does not answer, so nothing was done. Check that it is running: keyphoenix worker.")
)

// Certificate is one of Keyphoenix's own certificates, without its key.
type Certificate struct {
	ID         string    `json:"id"`
	State      string    `json:"state"`
	Thumbprint string    `json:"thumbprint"`
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	der        []byte
}

// PEM returns the public certificate in the form Entra accepts.
func (c Certificate) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.der})
}

// JWK returns the public key alone, in the form Okta accepts.
func (c Certificate) JWK() ([]byte, error) {
	cert, err := x509.ParseCertificate(c.der)
	if err != nil {
		return nil, err
	}
	key, err := selfcert.PublicJWK(cert)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(key, "", "  ")
}

// CheckRun is the result of testing a connection.
type CheckRun struct {
	RanAt  time.Time         `json:"ran_at"`
	Status string            `json:"status"`
	Checks []connector.Check `json:"checks"`
}

// Connection is a configured link to one provider.
type Connection struct {
	ID            string            `json:"id"`
	Connector     string            `json:"connector"`
	Name          string            `json:"name"`
	Demonstration bool              `json:"demonstration"`
	Config        map[string]string `json:"config"`
	CreatedAt     time.Time         `json:"created_at"`
	Certificates  []Certificate     `json:"certificates"` // active and pending
	LastCheck     *CheckRun         `json:"last_check"`
}

// Service manages connections. It cannot decrypt their private keys: whatever
// needs one is queued for the Worker.
type Service struct {
	db       *store.DB
	log      *audit.Log
	registry *connector.Registry
	patience time.Duration // how long a job may wait before the worker counts as away
}

// New returns a Service.
func New(db *store.DB, log *audit.Log, registry *connector.Registry) *Service {
	return &Service{db, log, registry, claimWithin}
}

func (s *Service) describe(id string) (connector.Connector, connector.Descriptor, error) {
	c, ok := s.registry.Get(id)
	if !ok {
		return nil, connector.Descriptor{}, auth.Invalid("Choose one of the available connectors.")
	}
	return c, c.Describe(), nil
}

// Create adds a connection and, if its connector needs one, has the worker
// create a certificate.
func (s *Service) Create(ctx context.Context, p *auth.Principal, connectorID, name string, config map[string]string) (string, error) {
	_, d, err := s.describe(connectorID)
	if err != nil {
		return "", err
	}
	if name, err = auth.CleanName(name); err != nil {
		return "", err
	}
	if config, err = connector.CleanConfig(d, config); err != nil {
		return "", auth.Invalid(err.Error())
	}
	id, job, err := s.create(ctx, p, d, name, config)
	if store.IsUnique(err) {
		return "", auth.Invalid("Another connection has this name.")
	}
	if err != nil || job == "" {
		return id, err
	}
	// The connection exists now. If the worker is away, the certificate follows
	// once it is back, so this is not an error.
	waitCtx, cancel := context.WithTimeout(ctx, s.patience)
	defer cancel()
	if err := s.wait(waitCtx, p.Tenant, job); err != nil {
		slog.Warn("a connection still waits for its certificate", "connection", id, "error", err)
	}
	return id, nil
}

func (s *Service) create(ctx context.Context, p *auth.Principal, d connector.Descriptor, name string, config map[string]string) (id, job string, err error) {
	err = s.db.InTenant(ctx, p.Tenant, func(tx pgx.Tx) error {
		if err := store.Lock(ctx, tx, store.LockConnections); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT connector FROM connections`)
		if err != nil {
			return err
		}
		existing, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, other := range existing {
			if _, od, err := s.describe(other); err == nil && od.Demonstration != d.Demonstration {
				if od.Demonstration {
					return auth.Invalid("Remove the demonstration connection first. Made-up and real data are never kept together.")
				}
				return auth.Invalid("The demonstration needs an empty installation. Made-up and real data are never kept together.")
			}
		}
		if err := tx.QueryRow(ctx, `INSERT INTO connections (connector, name, config) VALUES ($1, $2, $3) RETURNING id::text`,
			d.ID, name, config).Scan(&id); err != nil {
			return err
		}
		details := map[string]any{"name": name, "connector": d.ID, "demonstration": d.Demonstration, "settings": config}
		if d.UsesCertificate {
			if job, err = enqueue(ctx, tx, id, jobFirstCertificate); err != nil {
				return err
			}
			details["job_id"] = job
		}
		return s.log.Append(ctx, tx, event(p.Actor(), "connection.created", audit.Success, id, details))
	})
	return id, job, err
}

func event(actor audit.Actor, action, outcome, id string, details map[string]any) audit.Event {
	return audit.Event{Category: "connection", Action: action, Outcome: outcome, Actor: actor, TargetType: "connection", TargetID: id, Details: details}
}

// List returns every connection.
func (s *Service) List(ctx context.Context, p *auth.Principal) (list []Connection, err error) {
	err = s.db.InTenant(ctx, p.Tenant, func(tx pgx.Tx) error {
		list, err = s.load(ctx, tx, "")
		return err
	})
	return list, err
}

// Get returns one connection.
func (s *Service) Get(ctx context.Context, p *auth.Principal, id string) (c Connection, err error) {
	err = s.db.InTenant(ctx, p.Tenant, func(tx pgx.Tx) error {
		c, err = s.get(ctx, tx, id)
		return err
	})
	return c, err
}

func (s *Service) get(ctx context.Context, tx pgx.Tx, id string) (Connection, error) {
	if id == "" {
		return Connection{}, ErrNotFound
	}
	list, err := s.load(ctx, tx, id)
	if err != nil {
		return Connection{}, err
	}
	if len(list) == 0 {
		return Connection{}, ErrNotFound
	}
	return list[0], nil
}

func (s *Service) load(ctx context.Context, tx pgx.Tx, id string) ([]Connection, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, connector, name, config, created_at FROM connections
		WHERE $1 = '' OR id::text = $1 ORDER BY name`, id)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (c Connection, err error) {
		return c, row.Scan(&c.ID, &c.Connector, &c.Name, &c.Config, &c.CreatedAt)
	})
	if err != nil {
		return nil, err
	}
	for i := range list {
		c := &list[i]
		if _, d, err := s.describe(c.Connector); err == nil {
			c.Demonstration = d.Demonstration
		}
		rows, err := tx.Query(ctx, `SELECT id::text, state, thumbprint, not_before, not_after, certificate FROM connection_certificates
			WHERE connection_id = $1 AND state <> 'retired' ORDER BY state`, c.ID)
		if err != nil {
			return nil, err
		}
		if c.Certificates, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (x Certificate, err error) {
			return x, row.Scan(&x.ID, &x.State, &x.Thumbprint, &x.NotBefore, &x.NotAfter, &x.der)
		}); err != nil {
			return nil, err
		}
		var run CheckRun
		err = tx.QueryRow(ctx, `SELECT ran_at, status, results FROM connection_checks WHERE connection_id = $1 ORDER BY ran_at DESC LIMIT 1`, c.ID).
			Scan(&run.RanAt, &run.Status, &run.Checks)
		if err == nil {
			c.LastCheck = &run
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
	}
	return list, nil
}

// Update changes a connection's name and settings. The last test no longer
// says anything about the new settings, so a new one is needed.
func (s *Service) Update(ctx context.Context, p *auth.Principal, id, name string, config map[string]string) error {
	name, err := auth.CleanName(name)
	if err != nil {
		return err
	}
	err = s.db.InTenant(ctx, p.Tenant, func(tx pgx.Tx) error {
		c, err := s.get(ctx, tx, id)
		if err != nil {
			return err
		}
		_, d, err := s.describe(c.Connector)
		if err != nil {
			return err
		}
		if config, err = connector.CleanConfig(d, config); err != nil {
			return auth.Invalid(err.Error())
		}
		for _, f := range d.Fields {
			if f.Fixed && config[f.Key] != c.Config[f.Key] {
				return auth.Invalid("The " + f.Label + " cannot change. Add a new connection instead.")
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE connections SET name = $2, config = $3, updated_at = now() WHERE id = $1`, id, name, config); err != nil {
			return err
		}
		return s.log.Append(ctx, tx, event(p.Actor(), "connection.changed", audit.Success, id, map[string]any{
			"name_before": c.Name, "name_after": name, "settings_before": c.Config, "settings_after": config}))
	})
	if store.IsUnique(err) {
		return auth.Invalid("Another connection has this name.")
	}
	return err
}

// Delete removes a connection, its keys and everything found through it.
// Nothing changes at the provider.
func (s *Service) Delete(ctx context.Context, p *auth.Principal, id string) error {
	return s.db.InTenant(ctx, p.Tenant, func(tx pgx.Tx) error {
		c, err := s.get(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM connections WHERE id = $1`, id); err != nil {
			return err
		}
		return s.log.Append(ctx, tx, event(p.Actor(), "connection.removed", audit.Success, id, map[string]any{"name": c.Name, "connector": c.Connector}))
	})
}

func saveRun(ctx context.Context, tx pgx.Tx, id string, run CheckRun) error {
	results, err := json.Marshal(run.Checks)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO connection_checks (connection_id, status, results) VALUES ($1, $2, $3)`, id, run.Status, results)
	return err
}

func checkEvent(id string, run CheckRun, details map[string]any) audit.Event {
	calls := []map[string]string{}
	for _, c := range run.Checks {
		calls = append(calls, map[string]string{"check": c.ID, "call": c.Call, "outcome": string(c.Outcome)})
	}
	outcome := audit.Success
	if run.Status == "failed" {
		outcome = audit.Failure
	}
	details["status"], details["calls"] = run.Status, calls
	e := event(audit.System, "connection.tested", outcome, id, details)
	e.Category = "api_operation"
	return e
}

// Check has the worker test a connection, and returns the result.
func (s *Service) Check(ctx context.Context, p *auth.Principal, id string) (CheckRun, error) {
	if err := s.ask(ctx, p, id, jobCheck, "connection.test_requested"); err != nil {
		return CheckRun{}, err
	}
	c, err := s.Get(ctx, p, id)
	if err != nil {
		return CheckRun{}, err
	}
	if c.LastCheck == nil {
		return CheckRun{}, errors.New("the test left no result")
	}
	return *c.LastCheck, nil
}

const alreadyPending = "A new certificate is already waiting to be activated."

// AddCertificate has the worker make a replacement certificate. The active one
// stays in use until ActivateCertificate proves that the provider accepts the
// new one.
func (s *Service) AddCertificate(ctx context.Context, p *auth.Principal, id string) error {
	c, err := s.Get(ctx, p, id)
	if err != nil {
		return err
	}
	if _, d, err := s.describe(c.Connector); err != nil || !d.UsesCertificate {
		return auth.Invalid("This connection does not use a certificate.")
	}
	for _, x := range c.Certificates {
		if x.State == "pending" {
			return auth.Invalid(alreadyPending)
		}
	}
	return s.ask(ctx, p, id, jobNewCertificate, "connection.certificate_requested")
}

// ActivateCertificate has the worker switch to the pending certificate, which
// it does only after a successful sign-in with it.
func (s *Service) ActivateCertificate(ctx context.Context, p *auth.Principal, id string) error {
	return s.ask(ctx, p, id, jobActivate, "connection.activation_requested")
}

func firstProblem(checks []connector.Check) string {
	for _, c := range checks {
		if c.Required && c.Outcome != connector.Passed && c.Outcome != connector.Attention {
			return c.Name + ": " + c.Detail
		}
	}
	return ""
}
