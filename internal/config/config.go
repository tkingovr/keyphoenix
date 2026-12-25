// Package config reads Keyphoenix's settings from the environment.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds every setting the server needs.
type Config struct {
	// DatabaseURL is the login that serves requests. It cannot change the schema.
	DatabaseURL string
	// MasterKey wraps the data keys that authenticate the audit log. It must be
	// kept outside the database.
	MasterKey []byte
	// SetupToken must be entered to create the first administrator.
	SetupToken string
	Listen     string
	// PublicURL is the address people type in a browser.
	PublicURL *url.URL
	// CheckpointFile receives audit checkpoints. Empty means log output only.
	CheckpointFile     string
	CheckpointInterval time.Duration
	// TrustedProxies may report the visitor's address in X-Forwarded-For.
	TrustedProxies []netip.Prefix
	// TLSCertFile and TLSKeyFile make the server speak HTTPS itself.
	TLSCertFile, TLSKeyFile string
}

// SecureCookies reports whether cookies must be limited to HTTPS.
func (c Config) SecureCookies() bool { return c.PublicURL.Scheme == "https" }

// Load reads and validates the configuration.
func Load(getenv func(string) string) (Config, error) {
	c := Config{Listen: getenv("KEYPHOENIX_LISTEN"), CheckpointFile: getenv("KEYPHOENIX_CHECKPOINT_FILE")}
	if c.Listen == "" {
		c.Listen = ":8080"
	}
	var err error
	if c.DatabaseURL, err = valueOrFile(getenv, "KEYPHOENIX_DATABASE_URL"); err != nil {
		return c, err
	}
	if c.DatabaseURL == "" {
		return c, errors.New("KEYPHOENIX_DATABASE_URL is not set")
	}
	if c.MasterKey, err = Key(getenv, "KEYPHOENIX_MASTER_KEY"); err != nil {
		return c, err
	}
	if c.SetupToken, err = valueOrFile(getenv, "KEYPHOENIX_SETUP_TOKEN"); err != nil {
		return c, err
	}
	if c.SetupToken != "" && len(c.SetupToken) < 20 {
		return c, errors.New("KEYPHOENIX_SETUP_TOKEN must have at least 20 characters")
	}
	public := getenv("KEYPHOENIX_PUBLIC_URL")
	if public == "" {
		public = "http://localhost:8080"
	}
	c.PublicURL, err = url.Parse(public)
	if err != nil || c.PublicURL.Host == "" || strings.Trim(c.PublicURL.Path, "/") != "" {
		return c, errors.New("KEYPHOENIX_PUBLIC_URL must be an address such as https://keyphoenix.example.com, without a path")
	}
	switch c.PublicURL.Scheme {
	case "https":
	case "http":
		if !isLoopback(c.PublicURL.Hostname()) {
			return c, errors.New("KEYPHOENIX_PUBLIC_URL must use https unless it points to localhost")
		}
	default:
		return c, errors.New("KEYPHOENIX_PUBLIC_URL must start with https://")
	}
	c.CheckpointInterval = time.Hour
	if v := getenv("KEYPHOENIX_CHECKPOINT_INTERVAL"); v != "" {
		if c.CheckpointInterval, err = time.ParseDuration(v); err != nil || c.CheckpointInterval < time.Minute {
			return c, errors.New("KEYPHOENIX_CHECKPOINT_INTERVAL must be a duration of at least 1m, such as 1h")
		}
	}
	for _, v := range strings.Split(getenv("KEYPHOENIX_TRUSTED_PROXIES"), ",") {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return c, fmt.Errorf("KEYPHOENIX_TRUSTED_PROXIES: %q is not a range such as 10.0.0.0/8", v)
		}
		c.TrustedProxies = append(c.TrustedProxies, p)
	}
	c.TLSCertFile, c.TLSKeyFile = getenv("KEYPHOENIX_TLS_CERT_FILE"), getenv("KEYPHOENIX_TLS_KEY_FILE")
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return c, errors.New("set both KEYPHOENIX_TLS_CERT_FILE and KEYPHOENIX_TLS_KEY_FILE, or neither")
	}
	return c, nil
}

// Key reads a 32-byte key in base64 from the variable name, or from the file
// that name_FILE points to.
func Key(getenv func(string) string, name string) ([]byte, error) {
	v, err := valueOrFile(getenv, name)
	if err != nil {
		return nil, err
	}
	if v == "" {
		return nil, errors.New(name + " is not set; create one with: keyphoenix genkey")
	}
	// Never include the value in an error: errors are logged.
	key, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(key) != 32 {
		return nil, errors.New(name + " must be 32 random bytes in base64; create one with: keyphoenix genkey")
	}
	return key, nil
}

// RefuseWorkerKey fails if the worker key is within reach. The web server calls
// it: that process must not be able to sign in to a provider.
func RefuseWorkerKey(getenv func(string) string) error {
	if getenv("KEYPHOENIX_WORKER_KEY") != "" || getenv("KEYPHOENIX_WORKER_KEY_FILE") != "" {
		return errors.New("KEYPHOENIX_WORKER_KEY must not be given to the server, only to: keyphoenix worker, migrate and rotate-worker-key")
	}
	return nil
}

// MigrationDatabaseURL returns the login that owns the tables. Only the
// migrate and rotate commands use it; the server never does.
func MigrationDatabaseURL(getenv func(string) string) (string, error) {
	v, err := valueOrFile(getenv, "KEYPHOENIX_MIGRATION_DATABASE_URL")
	if err == nil && v == "" {
		err = errors.New("KEYPHOENIX_MIGRATION_DATABASE_URL is not set: the address of the login that owns the tables")
	}
	return v, err
}

// DatabaseURL returns the serving login alone, for commands that need nothing else.
func DatabaseURL(getenv func(string) string) (string, error) {
	v, err := valueOrFile(getenv, "KEYPHOENIX_DATABASE_URL")
	if err == nil && v == "" {
		err = errors.New("KEYPHOENIX_DATABASE_URL is not set")
	}
	return v, err
}

// Mail says how to reach the operator's mail server.
type Mail struct {
	Address     string // host:port
	ImplicitTLS bool   // encrypted from the first byte, instead of STARTTLS
	From        string
	Username    string
	Password    string
}

// Alerts holds what the worker needs to deliver alerts. These settings are not
// in the app, so that nobody who only has the app can point Keyphoenix at an
// address inside the network.
type Alerts struct {
	Mail *Mail // nil if no mail server is set up
	// InsideHosts lists the host:port pairs of webhook receivers that may have
	// an inside address or an unusual port.
	InsideHosts []string
}

// LoadAlerts reads the worker's settings for delivering alerts.
func LoadAlerts(getenv func(string) string) (a Alerts, err error) {
	for _, v := range strings.Split(getenv("KEYPHOENIX_WEBHOOK_INSIDE_HOSTS"), ",") {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		if !hostPort(v) {
			return a, fmt.Errorf("KEYPHOENIX_WEBHOOK_INSIDE_HOSTS: %q is not a host and port such as hooks.example.internal:443", v)
		}
		a.InsideHosts = append(a.InsideHosts, strings.ToLower(v))
	}
	m := Mail{Address: getenv("KEYPHOENIX_SMTP_ADDRESS"), From: getenv("KEYPHOENIX_SMTP_FROM"), Username: getenv("KEYPHOENIX_SMTP_USERNAME")}
	if m.Password, err = valueOrFile(getenv, "KEYPHOENIX_SMTP_PASSWORD"); err != nil {
		return a, err
	}
	if m.Address == "" {
		if m.From != "" || m.Username != "" || m.Password != "" {
			return a, errors.New("KEYPHOENIX_SMTP_ADDRESS is not set, but other KEYPHOENIX_SMTP settings are")
		}
		return a, nil
	}
	if !hostPort(m.Address) {
		return a, errors.New("KEYPHOENIX_SMTP_ADDRESS must be a host and port such as smtp.example.com:587")
	}
	if from, err := mail.ParseAddress(m.From); err != nil || from.Address != m.From {
		return a, errors.New("KEYPHOENIX_SMTP_FROM must be an email address such as keyphoenix@example.com")
	}
	if (m.Username == "") != (m.Password == "") {
		return a, errors.New("set both KEYPHOENIX_SMTP_USERNAME and KEYPHOENIX_SMTP_PASSWORD, or neither")
	}
	switch getenv("KEYPHOENIX_SMTP_TLS") {
	case "", "starttls":
	case "implicit":
		m.ImplicitTLS = true
	default:
		return a, errors.New("KEYPHOENIX_SMTP_TLS must be starttls or implicit; mail is never sent without encryption")
	}
	a.Mail = &m
	return a, nil
}

func hostPort(v string) bool {
	host, port, err := net.SplitHostPort(v)
	n, numErr := strconv.Atoi(port)
	return err == nil && host != "" && numErr == nil && n > 0 && n < 65536
}

func valueOrFile(getenv func(string) string, name string) (string, error) {
	if v := getenv(name); v != "" {
		return v, nil
	}
	path := getenv(name + "_FILE")
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read %s_FILE: %w", name, err)
	}
	return strings.TrimSpace(string(b)), nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
