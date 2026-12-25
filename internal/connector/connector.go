// Package connector defines what an integration must provide and enforces the
// limits it declares. See docs/connectors.md.
//
// This release is read-only: there is no interface for changing anything at a
// provider, and Register refuses a connector that claims it can.
package connector

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// CredentialKind is a type of credential.
type CredentialKind string

// Credential kinds.
const (
	ClientSecret    CredentialKind = "client_secret"
	Certificate     CredentialKind = "certificate"
	SAMLCertificate CredentialKind = "saml_signing_certificate"
)

// Kinds lists every credential kind.
var Kinds = []CredentialKind{ClientSecret, Certificate, SAMLCertificate}

// Capability is something a connector may be able to do.
type Capability string

// Capabilities.
const (
	Discovery    Capability = "discovery"
	Metadata     Capability = "metadata"
	Dependencies Capability = "dependencies"
	Create       Capability = "create"
	Rotate       Capability = "rotate"
	Revoke       Capability = "revoke"
	Health       Capability = "health"
)

// Capabilities lists every capability.
var Capabilities = []Capability{Discovery, Metadata, Dependencies, Create, Rotate, Revoke, Health}

// Writes reports whether the capability changes something at the provider.
func (c Capability) Writes() bool { return c == Create || c == Rotate || c == Revoke }

// Level says how far a capability goes.
type Level string

// Levels.
const (
	Supported   Level = "supported"
	Partial     Level = "partial"     // works with a limit; Reason says which
	Guided      Level = "guided"      // Keyphoenix gives instructions and a person acts
	Unavailable Level = "unavailable" // not possible, or not built yet; Reason says which
)

// Support is one entry in a connector's declaration. Capabilities are declared
// per credential kind because providers differ between kinds.
type Support struct {
	Kind       CredentialKind `json:"kind"`
	Capability Capability     `json:"capability"`
	Level      Level          `json:"level"`
	Reason     string         `json:"reason,omitempty"`
}

// Field is a setting an administrator fills in. Settings are identifiers, never
// secrets: they are stored and shown as entered.
type Field struct {
	Key      string `json:"key"`
	Label    string `json:"label"`
	Help     string `json:"help"`
	Format   string `json:"format"` // guid or boolean
	Required bool   `json:"required"`
	// Fixed fields say which provider account this is. They cannot change once
	// records exist, or two accounts' records would mix.
	Fixed bool `json:"fixed"`
}

// Descriptor is what a connector says about itself.
type Descriptor struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	// Demonstration connectors return made-up data. Everything that comes from
	// one must be labelled.
	Demonstration bool `json:"demonstration"`
	// UsesCertificate: Keyphoenix signs in with a certificate it creates.
	UsesCertificate bool      `json:"uses_certificate"`
	Fields          []Field   `json:"fields"`
	Capabilities    []Support `json:"capabilities"`
}

// Level returns the declared level, or Unavailable.
func (d Descriptor) Level(kind CredentialKind, c Capability) Level {
	for _, s := range d.Capabilities {
		if s.Kind == kind && s.Capability == c {
			return s.Level
		}
	}
	return Unavailable
}

func (d Descriptor) works(kind CredentialKind, c Capability) bool {
	l := d.Level(kind, c)
	return l == Supported || l == Partial
}

// Identity is what Keyphoenix signs in to a provider with.
type Identity struct {
	Certificate *x509.Certificate
	Key         crypto.Signer
}

// Target is one configured connection.
type Target struct {
	Config   map[string]string
	Identity *Identity // nil unless the connector uses a certificate
}

// CheckOutcome is the result of one connection check.
type CheckOutcome string

// Check outcomes.
const (
	Passed            CheckOutcome = "passed"
	MissingPermission CheckOutcome = "missing_permission"
	LicenseRequired   CheckOutcome = "license_required"
	Attention         CheckOutcome = "attention" // works, but something should change
	Failed            CheckOutcome = "failed"
	Skipped           CheckOutcome = "skipped"
)

// Check is one thing tested against the provider. Text in it must be written by
// the connector: provider messages can repeat private values.
type Check struct {
	ID         string       `json:"id"`
	Name       string       `json:"name"`
	Purpose    string       `json:"purpose"`
	Call       string       `json:"call,omitempty"`
	Permission string       `json:"permission,omitempty"`
	Required   bool         `json:"required"`
	Outcome    CheckOutcome `json:"outcome"`
	Detail     string       `json:"detail"`
	DocsURL    string       `json:"docs_url,omitempty"`
}

// Status sums up a connection's checks: connected, limited or failed.
func Status(checks []Check) string {
	status := "connected"
	if len(checks) == 0 {
		return "failed"
	}
	for _, c := range checks {
		if c.Required && c.Outcome != Passed && c.Outcome != Attention {
			return "failed"
		}
		if c.Outcome != Passed && c.Outcome != Skipped {
			status = "limited"
		}
	}
	return status
}

// Connector is an integration with one kind of provider.
type Connector interface {
	Describe() Descriptor
	// Check tests every read the connector relies on. It must not change anything.
	Check(ctx context.Context, t Target) []Check
}

// Discoverer is a connector that can list credentials.
type Discoverer interface {
	Connector
	// Discover passes each application to emit. It returns what it could not
	// read, so that a partial scan is never mistaken for a complete one.
	Discover(ctx context.Context, t Target, emit func(Application) error) (gaps []Gap, err error)
}

// Gap is something a scan could not read.
type Gap struct {
	Call   string `json:"call"`
	Reason string `json:"reason"`
}

// Application is an app registration or service principal found at a provider.
// Empty optional fields mean "unknown". SourceCall names the request that
// supplied the record.
type Application struct {
	Kind            string // app_registration or service_principal
	ExternalID      string
	AppID           string
	DisplayName     string
	ManagedByVendor bool
	Attributes      map[string]string
	SourceCall      string
	Owners          []Owner
	Credentials     []Credential
	Dependencies    []Dependency
}

// Owner is a person or identity listed as an application's owner.
type Owner struct {
	ExternalID  string
	DisplayName string
	SourceCall  string
}

// Credential is what is known about a credential. There is deliberately no
// field for a secret value or any part of one.
type Credential struct {
	Kind        CredentialKind
	ExternalID  string
	DisplayName string
	Thumbprint  string
	ValidFrom   time.Time
	ExpiresAt   time.Time
	Signing     *bool // SAML only: whether this certificate signs now
	SourceCall  string
}

// Dependency is a link a connector infers. Only a person can confirm one, so
// there is no way for a connector to say that it is confirmed.
type Dependency struct {
	Kind     string // application, service_principal, owner, business_service, secret_location or other
	Name     string
	Evidence string
}

// ErrCapability means a connector does not offer what was asked.
var ErrCapability = errors.New("the connector does not support this")

// Registry holds the built-in connectors. Connectors are compiled in; there is
// no way to load one at run time.
type Registry struct{ connectors []Connector }

// NewRegistry checks and registers connectors.
func NewRegistry(connectors ...Connector) (*Registry, error) {
	r := &Registry{}
	for _, c := range connectors {
		d := c.Describe()
		if err := checkDescriptor(c, d); err != nil {
			return nil, fmt.Errorf("connector %q: %w", d.ID, err)
		}
		if _, ok := r.Get(d.ID); ok {
			return nil, fmt.Errorf("connector %q is registered twice", d.ID)
		}
		r.connectors = append(r.connectors, c)
	}
	return r, nil
}

func checkDescriptor(c Connector, d Descriptor) error {
	if d.ID == "" || d.Name == "" {
		return errors.New("needs an id and a name")
	}
	_, discovers := c.(Discoverer)
	for _, kind := range Kinds {
		for _, cp := range Capabilities {
			n := 0
			for _, s := range d.Capabilities {
				if s.Kind != kind || s.Capability != cp {
					continue
				}
				n++
				if s.Level != Supported && s.Reason == "" {
					return fmt.Errorf("%s for %s needs a reason", cp, kind)
				}
			}
			if n != 1 {
				return fmt.Errorf("declares %s for %s %d times, want once", cp, kind, n)
			}
			if !d.works(kind, cp) {
				continue
			}
			if cp.Writes() {
				return fmt.Errorf("claims it can %s a %s, but this release is read-only", cp, kind)
			}
			if !discovers && (cp == Discovery || cp == Metadata || cp == Dependencies) {
				return fmt.Errorf("claims %s but cannot discover", cp)
			}
		}
	}
	return nil
}

// Get returns a connector by id.
func (r *Registry) Get(id string) (Connector, bool) {
	i := slices.IndexFunc(r.connectors, func(c Connector) bool { return c.Describe().ID == id })
	if i < 0 {
		return nil, false
	}
	return r.connectors[i], true
}

// Describe lists all connectors.
func (r *Registry) Describe() []Descriptor {
	out := make([]Descriptor, len(r.connectors))
	for i, c := range r.connectors {
		out[i] = c.Describe()
	}
	return out
}

// Discover runs a scan and holds the connector to its declaration: a record it
// did not say it could supply stops the scan.
func (r *Registry) Discover(ctx context.Context, id string, t Target, emit func(Application) error) ([]Gap, error) {
	c, ok := r.Get(id)
	if !ok {
		return nil, fmt.Errorf("unknown connector %q", id)
	}
	d := c.Describe()
	dc, ok := c.(Discoverer)
	if !ok || !slices.ContainsFunc(Kinds, func(k CredentialKind) bool { return d.works(k, Discovery) }) {
		return nil, fmt.Errorf("%s: discovery: %w", d.Name, ErrCapability)
	}
	return dc.Discover(ctx, t, func(a Application) error {
		if err := checkApplication(d, a); err != nil {
			return fmt.Errorf("%s returned an invalid record: %w", d.Name, err)
		}
		return emit(a)
	})
}

func checkApplication(d Descriptor, a Application) error {
	if a.Kind != "app_registration" && a.Kind != "service_principal" {
		return fmt.Errorf("unknown application kind %q", a.Kind)
	}
	if a.ExternalID == "" || a.SourceCall == "" {
		return errors.New("application without an identifier or source")
	}
	for _, o := range a.Owners {
		if o.ExternalID == "" || o.SourceCall == "" {
			return errors.New("owner without an identifier or source")
		}
	}
	for _, c := range a.Credentials {
		if !slices.Contains(Kinds, c.Kind) || !d.works(c.Kind, Discovery) {
			return fmt.Errorf("discovery of %q: %w", c.Kind, ErrCapability)
		}
		if c.ExternalID == "" || c.SourceCall == "" {
			return errors.New("credential without an identifier or source")
		}
		if c.Signing != nil && c.Kind != SAMLCertificate {
			return errors.New("only a SAML certificate can be marked as signing")
		}
	}
	if len(a.Dependencies) > 0 && !slices.ContainsFunc(Kinds, func(k CredentialKind) bool { return d.works(k, Dependencies) }) {
		return fmt.Errorf("dependencies: %w", ErrCapability)
	}
	for _, dep := range a.Dependencies {
		if dep.Name == "" || dep.Evidence == "" {
			return errors.New("dependency without a name or evidence")
		}
	}
	return nil
}

var guid = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// CleanConfig validates settings against the connector's fields and returns
// them in a standard form. The error is safe to show, and never repeats what
// was entered, because people paste secrets into the wrong box.
func CleanConfig(d Descriptor, in map[string]string) (map[string]string, error) {
	out := map[string]string{}
	for k := range in {
		if !slices.ContainsFunc(d.Fields, func(f Field) bool { return f.Key == k }) {
			return nil, errors.New("This connector has no such setting.")
		}
	}
	for _, f := range d.Fields {
		v := strings.ToLower(strings.TrimSpace(in[f.Key]))
		if v == "" {
			if f.Required {
				return nil, fmt.Errorf("Enter the %s.", f.Label)
			}
			continue
		}
		switch f.Format {
		case "guid":
			if !guid.MatchString(v) {
				return nil, fmt.Errorf("%s must look like 00000000-0000-0000-0000-000000000000.", f.Label)
			}
		case "boolean":
			if v != "true" && v != "false" {
				return nil, fmt.Errorf("%s must be true or false.", f.Label)
			}
		default:
			return nil, fmt.Errorf("%s has an unknown format.", f.Label)
		}
		out[f.Key] = v
	}
	return out, nil
}
