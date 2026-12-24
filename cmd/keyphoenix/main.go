// Command keyphoenix runs the server and its maintenance commands.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/tkingovr/keyphoenix/internal/audit"
	"github.com/tkingovr/keyphoenix/internal/auth"
	"github.com/tkingovr/keyphoenix/internal/config"
	"github.com/tkingovr/keyphoenix/internal/connection"
	"github.com/tkingovr/keyphoenix/internal/connector"
	"github.com/tkingovr/keyphoenix/internal/connector/demo"
	"github.com/tkingovr/keyphoenix/internal/connector/entra"
	"github.com/tkingovr/keyphoenix/internal/httpapi"
	"github.com/tkingovr/keyphoenix/internal/secretbox"
	"github.com/tkingovr/keyphoenix/internal/store"
	"github.com/tkingovr/keyphoenix/web"
)

const usage = `Usage: keyphoenix [command]

  serve          run the server (default)
  genkey         print a new master key
  verify-audit   check the audit log against its checkpoints
  healthcheck    ask a running server on this machine whether it is healthy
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
	case "genkey":
		fmt.Println(base64.StdEncoding.EncodeToString(secretbox.NewMasterKey()))
	case "verify-audit":
		err = verifyAudit(ctx)
	case "healthcheck":
		err = healthcheck(ctx)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func open(ctx context.Context) (config.Config, *store.DB, *audit.Log, error) {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return cfg, nil, nil, err
	}
	db, err := store.Open(ctx, cfg.DatabaseURL, cfg.MasterKey)
	if err != nil {
		return cfg, nil, nil, err
	}
	log, err := audit.New(db, cfg.MasterKey)
	if err != nil {
		db.Close()
	}
	return cfg, db, log, err
}

func serve(ctx context.Context) error {
	cfg, db, log, err := open(ctx)
	if err != nil {
		return err
	}
	defer db.Close()
	if db.Superuser {
		slog.Warn("the database login is a superuser; use an ordinary one, as docs/install.md describes")
	}
	registry, err := connector.NewRegistry(entra.New(), demo.Connector{})
	if err != nil {
		return err
	}
	connections, err := connection.New(db, log, cfg.MasterKey, registry)
	if err != nil {
		return err
	}
	accounts := auth.New(db, log, cfg.SetupToken)
	if needs, err := accounts.NeedsSetup(ctx); err != nil {
		return err
	} else if needs && !accounts.SetupEnabled() {
		slog.Warn("nobody can sign in yet: set KEYPHOENIX_SETUP_TOKEN and restart to create the first administrator")
	}
	checkpoints := checkpointFile(cfg.CheckpointFile)
	handler, err := (&httpapi.Server{DB: db, Auth: accounts, Connections: connections, Registry: registry, Log: log,
		Checkpoints: checkpoints.read, Pages: web.Pages(), SecureCookies: cfg.SecureCookies(),
		PublicOrigin: cfg.PublicURL.Scheme + "://" + cfg.PublicURL.Host, TrustedProxies: cfg.TrustedProxies}).Handler()
	if err != nil {
		return err
	}
	go maintain(ctx, db, log, accounts, checkpoints, cfg.CheckpointInterval)

	srv := &http.Server{Addr: cfg.Listen, Handler: handler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: connection.CheckTimeout + 30*time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10}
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
				slog.Info("audit checkpoint", "tenant", c.Tenant, "seq", c.Seq, "hash", c.Hash)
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

func verifyAudit(ctx context.Context) error {
	cfg, db, log, err := open(ctx)
	if err != nil {
		return err
	}
	defer db.Close()
	checkpoints, err := checkpointFile(cfg.CheckpointFile).read()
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
