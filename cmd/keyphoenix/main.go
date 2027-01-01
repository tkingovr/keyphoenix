// Command keyphoenix runs the server and its maintenance commands.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/tkingovr/keyphoenix/internal/alert"
	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/auth"
	"github.com/tkingovr/keyphoenix/internal/config"
	"github.com/tkingovr/keyphoenix/internal/connection"
	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/connector/demo"
	"github.com/tkingovr/keyphoenix/internal/connector/entra"
	"github.com/tkingovr/keyphoenix/internal/connector/keyvault"
	"github.com/tkingovr/keyphoenix/internal/connector/okta"
	"github.com/tkingovr/keyphoenix/internal/httpapi"
	"github.com/tkingovr/keyphoenix/internal/inventory"
	"github.com/tkingovr/keyphoenix/internal/scan"
	"github.com/tkingovr/keyphoenix/internal/secretbox"
	"github.com/tkingovr/keyphoenix/internal/store"
	"github.com/tkingovr/keyphoenix/web"
)

const usage = `Usage: keyphoenix [command]

  serve               run the web server (default)
  worker              run scans, connection tests and alerts; needs the worker key
  migrate             bring the database up to date; needs the login that owns the tables
  genkey              print a new master key or worker key
  rotate-master-key   replace the master key; stop the server and the worker first
  rotate-worker-key   replace the worker key; stop the worker first
  audit-key           print the public key that checks audit checkpoints
  verify-audit        check the audit log against its checkpoints
                      with --public-key KEY: check without the master key
  healthcheck         ask a running server on this machine whether it is healthy
  healthcheck worker  check that a worker with these settings can do its work
`

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	command := "serve"
	if len(os.Args) > 1 {
		command = os.Args[1]
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch command {
	case "serve":
		err = serve(ctx)
	case "worker":
		err = work(ctx)
	case "migrate":
		err = migrate(ctx)
	case "genkey":
		fmt.Println(base64.StdEncoding.EncodeToString(secretbox.NewKey()))
	case "rotate-master-key":
		err = rotate(ctx, "MASTER", store.RotateMasterKey)
	case "rotate-worker-key":
		err = rotate(ctx, "WORKER", store.RotateWorkerKey)
	case "audit-key":
		err = auditKey(ctx)
	case "verify-audit":
		err = verifyAudit(ctx, os.Args[2:])
	case "healthcheck":
		if len(os.Args) > 2 && os.Args[2] == "worker" {
			err = workerHealthcheck(ctx)
		} else {
			err = healthcheck(ctx)
		}
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

// app is what every command that reads the database with the master key needs.
type app struct {
	cfg config.Config
	db  *store.DB
	log *audit.Log
	// channels encrypts where alerts go.
	channels *secretbox.Keyring
}

func open(ctx context.Context) (*app, error) {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return nil, err
	}
	db, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, err
	}
	a := &app{cfg: cfg, db: db}
	var rings [3]*secretbox.Keyring
	for i, purpose := range []string{secretbox.AuditChain, secretbox.AuditCheckpoints, secretbox.AlertChannels} {
		if rings[i], err = db.Keyring(ctx, cfg.MasterKey, purpose); err != nil {
			db.Close()
			return nil, err
		}
	}
	a.channels = rings[2]
	if a.log, err = audit.New(db, rings[0], rings[1]); err != nil {
		db.Close()
		return nil, err
	}
	return a, nil
}

func migrate(ctx context.Context) error {
	url, err := config.MigrationDatabaseURL(os.Getenv)
	if err != nil {
		return err
	}
	key, err := config.Key(os.Getenv, "KEYPHOENIX_MASTER_KEY")
	if err != nil {
		return err
	}
	workerKey, err := config.Key(os.Getenv, "KEYPHOENIX_WORKER_KEY")
	if err != nil {
		return err
	}
	if err := store.Migrate(ctx, url, key, workerKey); err != nil {
		return err
	}
	slog.Info("the database is up to date")
	return nil
}

// rotate wraps data keys with KEYPHOENIX_NEW_MASTER_KEY or
// KEYPHOENIX_NEW_WORKER_KEY. What the data keys protect is untouched.
func rotate(ctx context.Context, name string, replace func(ctx context.Context, url string, from, to []byte) (int, error)) error {
	url, err := config.MigrationDatabaseURL(os.Getenv)
	if err != nil {
		return err
	}
	from, err := config.Key(os.Getenv, "KEYPHOENIX_"+name+"_KEY")
	if err != nil {
		return err
	}
	to, err := config.Key(os.Getenv, "KEYPHOENIX_NEW_"+name+"_KEY")
	if err != nil {
		return err
	}
	n, err := replace(ctx, url, from, to)
	if err != nil {
		return err
	}
	slog.Info("key replaced; start Keyphoenix with the new key and destroy the old one once it runs", "data_keys", n)
	return nil
}

func auditKey(ctx context.Context) error {
	a, err := open(ctx)
	if err != nil {
		return err
	}
	defer a.db.Close()
	id, key := a.log.PublicKey()
	return json.NewEncoder(os.Stdout).Encode(map[string]string{"algorithm": "Ed25519", "key_id": id, "public_key": key})
}

func registry() (*connector.Registry, error) {
	return connector.NewRegistry(entra.New(), okta.New(), keyvault.New(), demo.Connector{})
}

// work runs everything that signs in to providers or sends alerts, so that the
// server connects to nothing but the database. It listens on no port, and
// is the only long-running process with the key that opens connection keys.
func work(ctx context.Context) error {
	delivery, err := config.LoadAlerts(os.Getenv)
	if err != nil {
		return err
	}
	a, keys, err := openWorker(ctx)
	if err != nil {
		return err
	}
	defer a.db.Close()
	registry, err := registry()
	if err != nil {
		return err
	}
	connections, err := connection.NewWorker(a.db, a.log, keys, registry)
	if err != nil {
		return err
	}
	alerts, err := alert.NewWorker(a.db, a.log, a.channels, registry, delivery, a.cfg.PublicURL.Scheme+"://"+a.cfg.PublicURL.Host)
	if err != nil {
		return err
	}
	slog.Info("worker ready", "mail_server", delivery.Mail != nil)
	var wg sync.WaitGroup
	wg.Go(func() { connections.Run(ctx) })
	wg.Go(func() { scan.NewRunner(a.db, a.log, registry, connections).Run(ctx) })
	wg.Go(func() { alerts.Run(ctx) })
	wg.Wait() // running work is recorded as stopped before the database closes
	return nil
}

func openWorker(ctx context.Context) (*app, *secretbox.Keyring, error) {
	key, err := config.Key(os.Getenv, "KEYPHOENIX_WORKER_KEY")
	if err != nil {
		return nil, nil, err
	}
	a, err := open(ctx)
	if err != nil {
		return nil, nil, err
	}
	keys, err := a.db.Keyring(ctx, key, secretbox.ConnectionKeys)
	if err != nil {
		a.db.Close()
		return nil, nil, err
	}
	return a, keys, nil
}

// workerHealthcheck proves that the database answers and that the keys match
// it. The worker listens on no port to ask; its container shows that it runs.
func workerHealthcheck(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	a, _, err := openWorker(ctx)
	if err == nil {
		a.db.Close()
	}
	return err
}

func serve(ctx context.Context) error {
	if err := config.RefuseWorkerKey(os.Getenv); err != nil {
		return err
	}
	a, err := open(ctx)
	if err != nil {
		return err
	}
	cfg, db, log := a.cfg, a.db, a.log
	defer db.Close()
	registry, err := registry()
	if err != nil {
		return err
	}
	connections := connection.New(db, log, registry)
	accounts := auth.New(db, log, cfg.SetupToken)
	if needs, err := accounts.NeedsSetup(ctx); err != nil {
		return err
	} else if needs && !accounts.SetupEnabled() {
		slog.Warn("nobody can sign in yet: set KEYPHOENIX_SETUP_TOKEN and restart to create the first administrator")
	}
	alerts, err := alert.New(db, log, a.channels)
	if err != nil {
		return err
	}
	checkpoints := checkpointFile(cfg.CheckpointFile)
	handler, err := (&httpapi.Server{DB: db, Auth: accounts, Connections: connections, Scans: scan.New(db, log, registry), Registry: registry, Log: log,
		Alerts: alerts, Inventory: inventory.New(db, log, registry),
		Checkpoints: checkpoints.read, Pages: web.Pages(), SecureCookies: cfg.SecureCookies(),
		PublicOrigin: cfg.PublicURL.Scheme + "://" + cfg.PublicURL.Host, TrustedProxies: cfg.TrustedProxies}).Handler()
	if err != nil {
		return err
	}
	go maintain(ctx, db, log, accounts, checkpoints, cfg.CheckpointInterval)

	srv := &http.Server{Addr: cfg.Listen, Handler: handler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: connection.AskTimeout + 10*time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10}
	failed := make(chan error, 1)
	go func() {
		if cfg.TLSCertFile != "" {
			failed <- srv.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile)
			return
		}
		failed <- srv.ListenAndServe()
	}()
	slog.Info("ready", "listen", cfg.Listen, "public_url", cfg.PublicURL.String())
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}

// maintain writes audit checkpoints and removes ended sessions.
func maintain(ctx context.Context, db *store.DB, log *audit.Log, accounts *auth.Service, file checkpointFile, every time.Duration) {
	last := map[string]int64{}
	for {
		tenants, err := db.Tenants(ctx)
		if err != nil {
			slog.Error("maintenance failed", "error", err)
		}
		for _, tenant := range tenants {
			if err := accounts.Cleanup(ctx, tenant); err != nil {
				slog.Error("session cleanup failed", "error", err)
			}
			c, err := log.Checkpoint(ctx, tenant)
			if err == nil && c.Seq > last[tenant] {
				slog.Info("audit checkpoint", "tenant", c.Tenant, "seq", c.Seq, "hash", c.Hash, "at", c.At, "key_id", c.KeyID, "signature", c.Signature)
				err = file.append(c)
			}
			if err != nil {
				slog.Error("audit checkpoint failed", "error", err)
				continue
			}
			last[tenant] = c.Seq
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

type checkpointFile string

func (f checkpointFile) append(c audit.Checkpoint) error {
	if f == "" {
		return nil
	}
	line, err := json.Marshal(c)
	if err != nil {
		return err
	}
	h, err := os.OpenFile(string(f), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = h.Write(append(line, '\n'))
	return errors.Join(err, h.Close())
}

func (f checkpointFile) read() ([]audit.Checkpoint, error) {
	if f == "" {
		return nil, nil
	}
	b, err := os.ReadFile(string(f))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return audit.ParseCheckpoints(string(b))
}

// verifyAudit checks every tenant's chain. With --public-key it needs neither
// the master key nor the owner's login, so an auditor can run it: it then
// proves only what the signed checkpoints cover.
func verifyAudit(ctx context.Context, args []string) error {
	var db *store.DB
	var log *audit.Log
	file := checkpointFile(os.Getenv("KEYPHOENIX_CHECKPOINT_FILE"))
	switch {
	case len(args) == 0:
		a, err := open(ctx)
		if err != nil {
			return err
		}
		db, log = a.db, a.log
	case len(args) == 2 && args[0] == "--public-key":
		public, err := base64.StdEncoding.DecodeString(args[1])
		if err != nil || len(public) != ed25519.PublicKeySize {
			return errors.New("--public-key must be the public_key value that keyphoenix audit-key prints")
		}
		url, err := config.DatabaseURL(os.Getenv)
		if err != nil {
			return err
		}
		if db, err = store.Open(ctx, url); err != nil {
			return err
		}
		log = audit.NewVerifier(db, public)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	defer db.Close()
	checkpoints, err := file.read()
	if err != nil {
		return err
	}
	tenants, err := db.Tenants(ctx)
	if err != nil {
		return err
	}
	intact := true
	for _, tenant := range tenants {
		rep, err := log.Verify(ctx, tenant, checkpoints)
		if err != nil {
			return err
		}
		if err := json.NewEncoder(os.Stdout).Encode(rep); err != nil {
			return err
		}
		intact = intact && rep.Intact
	}
	if !intact {
		return errors.New("the audit log was altered")
	}
	return nil
}

// healthcheck lets the container test itself without a shell or curl.
func healthcheck(ctx context.Context) error {
	listen := os.Getenv("KEYPHOENIX_LISTEN")
	if listen == "" {
		listen = ":8080"
	}
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	if os.Getenv("KEYPHOENIX_TLS_CERT_FILE") != "" {
		// The certificate names the public address, not this one, so only
		// check that the server accepts connections.
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 3*time.Second)
		if err != nil {
			return err
		}
		return conn.Close()
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort("127.0.0.1", port)+"/api/v1/health", nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health answer %d", resp.StatusCode)
	}
	return nil
}
