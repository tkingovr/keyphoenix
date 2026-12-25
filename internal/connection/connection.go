// Package connection manages configured links to identity providers and
// Keyphoenix's own sign-in certificates for them.
package connection

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/auth"
	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/secretbox"
	"github.com/tkingovr/keyphoenix/internal/selfcert"
	"github.com/tkingovr/keyphoenix/internal/store"
)

// Errors that callers turn into specific answers.
var (
	ErrNotFound = errors.New("Not found.")
	ErrBusy     = errors.New("This connection is already being tested. Wait for the result.")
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

// Service manages connections.
type Service struct {
	db       *store.DB
	log      *audit.Log
	box      *secretbox.Box
	registry *connector.Registry
	busy     chan struct{} // limits checks that run at once
}

// New returns a Service. keys encrypts the connections' private keys.
func New(db *store.DB, log *audit.Log, keys *secretbox.Keyring, registry *connector.Registry) (*Service, error) {
	box, err := secretbox.New(keys)
	if err != nil {
		return nil, err
	}
	return &Service{db, log, box, registry, make(chan struct{}, 4)}, nil
}

func (s *Service) describe(id string) (connector.Connector, connector.Descriptor, error) {
	c, ok := s.registry.Get(id)
	if !ok {
		return nil, connector.Descriptor{}, auth.Invalid("Choose one of the available connectors.")
	}
	return c, c.Describe(), nil
}

// keyContext ties an encrypted key to its place, so it cannot be moved to
// another record.
func keyContext(tenant, connectionID, thumbprint string) string {
	return "connection_certificates.private_key/" + tenant + "/" + connectionID + "/" + thumbprint
}

// Create adds a connection and, if its connector needs one, a certificate.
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
	id, err := s.create(ctx, p, d, name, config)
	if store.IsUnique(err) {
		return "", auth.Invalid("Another connection has this name.")
	}
	return id, err
}

func (s *Service) create(ctx context.Context, p *auth.Principal, d connector.Descriptor, name string, config map[string]string) (id string, err error) {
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
			thumbprint, err := s.addCertificate(ctx, tx, p.Tenant, id, "active")
			if err != nil {
				return err
			}
			details["certificate_thumbprint"] = thumbprint
		}
		return s.log.Append(ctx, tx, event(p.Actor(), "connection.created", audit.Success, id, details))
	})
	return id, err
}

func event(actor audit.Actor, action, outcome, id string, details map[string]any) audit.Event {
	return audit.Event{Category: "connection", Action: action, Outcome: outcome, Actor: actor, TargetType: "connection", TargetID: id, Details: details}
}

func (s *Service) addCertificate(ctx context.Context, tx pgx.Tx, tenant, connectionID, state string) (thumbprint string, err error) {
	identity, err := selfcert.New("Keyphoenix read access", time.Now())
	if err != nil {
		return "", err
	}
	key, err := x509.MarshalPKCS8PrivateKey(identity.Key)
	if err != nil {
		return "", err
	}
	thumbprint = selfcert.Thumbprint(identity.Certificate)
	_, err = tx.Exec(ctx, `INSERT INTO connection_certificates (connection_id, state, certificate, thumbprint, not_before, not_after, private_key)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`, connectionID, state, identity.Certificate.Raw, thumbprint,
		identity.Certificate.NotBefore, identity.Certificate.NotAfter, s.box.Seal(key, keyContext(tenant, connectionID, thumbprint)))
	return thumbprint, err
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

// target loads what a connector needs to reach the provider. state selects the
// active or the pending certificate.
func (s *Service) target(ctx context.Context, tenant, id, state string) (c Connection, conn connector.Connector, t connector.Target, err error) {
	var sealed, der []byte
	var d connector.Descriptor
	err = s.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		if c, err = s.get(ctx, tx, id); err != nil {
			return err
		}
		if conn, d, err = s.describe(c.Connector); err != nil || !d.UsesCertificate {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT certificate, private_key FROM connection_certificates WHERE connection_id = $1 AND state = $2`, id, state).Scan(&der, &sealed)
		if errors.Is(err, pgx.ErrNoRows) {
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
	raw, err := s.box.Open(sealed, keyContext(tenant, id, selfcert.Thumbprint(cert)))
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

// CheckTimeout bounds one test of a connection.
const CheckTimeout = 90 * time.Second

func (s *Service) run(ctx context.Context, conn connector.Connector, t connector.Target) (CheckRun, error) {
	select {
	case s.busy <- struct{}{}:
		defer func() { <-s.busy }()
	default:
		return CheckRun{}, ErrBusy
	}
	ctx, cancel := context.WithTimeout(ctx, CheckTimeout)
	defer cancel()
	checks := conn.Check(ctx, t)
	return CheckRun{Status: connector.Status(checks), Checks: checks}, nil
}

// Check tests a connection and keeps the result.
func (s *Service) Check(ctx context.Context, p *auth.Principal, id string) (CheckRun, error) {
	_, conn, t, err := s.target(ctx, p.Tenant, id, "active")
	if err != nil {
		return CheckRun{}, err
	}
	run, err := s.run(ctx, conn, t)
	if err != nil {
		return run, err
	}
	// Keep the result even if the browser has gone.
	return run, s.record(context.WithoutCancel(ctx), p.Tenant, p.Actor(), id, &run)
}

func (s *Service) record(ctx context.Context, tenant string, actor audit.Actor, id string, run *CheckRun) error {
	return s.db.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		if err := s.saveRun(ctx, tx, id, run); err != nil {
			return err
		}
		return s.log.Append(ctx, tx, checkEvent(actor, id, *run))
	})
}

// ForScan prepares a scan. It tests the connection first and keeps the result,
// so every scan notices lost permissions, and none runs with an identity that
// could change something at the provider. If the test fails, the error is a
// connector.Failure with the reason.
func (s *Service) ForScan(ctx context.Context, tenant, id string) (connectorID string, t connector.Target, err error) {
	c, conn, t, err := s.target(ctx, tenant, id, "active")
	if err != nil {
		return "", t, err
	}
	checkCtx, cancel := context.WithTimeout(ctx, CheckTimeout)
	defer cancel()
	checks := conn.Check(checkCtx, t)
	if err := ctx.Err(); err != nil {
		return "", t, err // the scan was stopped, which says nothing about the connection
	}
	run := CheckRun{Status: connector.Status(checks), Checks: checks}
	if err := s.record(ctx, tenant, audit.System, id, &run); err != nil {
		return "", t, err
	}
	if run.Status == "failed" {
		return "", t, &connector.Failure{Reason: strings.TrimSpace("The connection test failed, so nothing was read. " + firstProblem(checks))}
	}
	return c.Connector, t, nil
}

func (s *Service) saveRun(ctx context.Context, tx pgx.Tx, id string, run *CheckRun) error {
	results, err := json.Marshal(run.Checks)
	if err != nil {
		return err
	}
	return tx.QueryRow(ctx, `INSERT INTO connection_checks (connection_id, status, results) SELECT id, $2, $3 FROM connections WHERE id = $1
		RETURNING ran_at`, id, run.Status, results).Scan(&run.RanAt)
}

func checkEvent(actor audit.Actor, id string, run CheckRun) audit.Event {
	calls := []map[string]string{}
	for _, c := range run.Checks {
		calls = append(calls, map[string]string{"check": c.ID, "call": c.Call, "outcome": string(c.Outcome)})
	}
	outcome := audit.Success
	if run.Status == "failed" {
		outcome = audit.Failure
	}
	e := event(actor, "connection.tested", outcome, id, map[string]any{"status": run.Status, "calls": calls})
	e.Category = "api_operation"
	return e
}

// AddCertificate makes a replacement certificate. The active one stays in use
// until ActivateCertificate proves that the provider accepts the new one.
func (s *Service) AddCertificate(ctx context.Context, p *auth.Principal, id string) error {
	return s.db.InTenant(ctx, p.Tenant, func(tx pgx.Tx) error {
		c, err := s.get(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, d, err := s.describe(c.Connector); err != nil || !d.UsesCertificate {
			return auth.Invalid("This connection does not use a certificate.")
		}
		thumbprint, err := s.addCertificate(ctx, tx, p.Tenant, id, "pending")
		if store.IsUnique(err) {
			return auth.Invalid("A new certificate is already waiting to be activated.")
		} else if err != nil {
			return err
		}
		return s.log.Append(ctx, tx, event(p.Actor(), "connection.certificate_created", audit.Success, id, map[string]any{"thumbprint": thumbprint}))
	})
}

// ActivateCertificate switches to the pending certificate, but only after a
// successful sign-in with it. The old private key is then erased.
func (s *Service) ActivateCertificate(ctx context.Context, p *auth.Principal, id string) (CheckRun, error) {
	c, conn, t, err := s.target(ctx, p.Tenant, id, "pending")
	if err != nil {
		return CheckRun{}, err
	}
	run, err := s.run(ctx, conn, t)
	if err != nil {
		return run, err
	}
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
		if err := s.log.Write(ctx, p.Tenant, event(p.Actor(), "connection.certificate_activated", audit.Failure, id, details)); err != nil {
			return run, err
		}
		return run, auth.Invalid(fmt.Sprintf("The new certificate does not work yet, so the current one stays in use. %s", firstProblem(run.Checks)))
	}
	err = s.db.InTenant(ctx, p.Tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE connection_certificates SET state = 'retired', private_key = NULL WHERE connection_id = $1 AND state = 'active'`, id); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE connection_certificates SET state = 'active' WHERE connection_id = $1 AND state = 'pending' AND thumbprint = $2`, id, thumbprint)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound // someone else changed it meanwhile
		}
		if err := s.saveRun(ctx, tx, id, &run); err != nil {
			return err
		}
		return s.log.Append(ctx, tx, event(p.Actor(), "connection.certificate_activated", audit.Success, id, details))
	})
	return run, err
}

func firstProblem(checks []connector.Check) string {
	for _, c := range checks {
		if c.Required && c.Outcome != connector.Passed && c.Outcome != connector.Attention {
			return c.Name + ": " + c.Detail
		}
	}
	return ""
}
