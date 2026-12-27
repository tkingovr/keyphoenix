// Package demo is a connector with made-up data. It contacts nothing. It lets
// people try Keyphoenix, and developers build on it, without a real provider.
package demo

import (
	"context"
	"time"

	"github.com/tkingovr/keyphoenix/internal/connector"
)

// Connector is the demonstration connector.
type Connector struct {
	// Now can be replaced in tests. Expiry dates are relative to today, so the
	// demonstration never goes stale.
	Now func() time.Time
}

// Describe implements connector.Connector.
func (Connector) Describe() connector.Descriptor {
	d := connector.Descriptor{
		ID:            "demo",
		Name:          "Demonstration",
		Description:   "Made-up applications and credentials for trying Keyphoenix. It contacts no other system.",
		Demonstration: true,
		Fields:        []connector.Field{},
	}
	for _, k := range connector.Kinds {
		for _, c := range connector.Capabilities {
			s := connector.Support{Kind: k, Capability: c, Level: connector.Supported}
			switch {
			case k.InVault():
				s.Level, s.Reason = connector.Unavailable, connector.NoVault
			case c.Writes():
				s.Level, s.Reason = connector.Unavailable, "This release is read-only."
			case c == connector.Health:
				s.Level, s.Reason = connector.Unavailable, "Arrives with the renewal workflow."
			}
			d.Capabilities = append(d.Capabilities, s)
		}
	}
	return d
}

// Check implements connector.Connector. The results are invented, and shaped
// like those of a real connection that lacks some optional access.
func (Connector) Check(ctx context.Context, _ connector.Target) []connector.Check {
	checks := []connector.Check{
		{ID: "sign_in", Name: "Sign in", Purpose: "Proves that the connection is set up.", Required: true,
			Outcome: connector.Passed, Detail: "Demonstration: signed in."},
		{ID: "applications", Name: "Applications and credentials", Purpose: "Lists applications and when their credentials expire.", Required: true,
			Outcome: connector.Passed, Detail: "Demonstration: five applications can be read."},
		{ID: "sign_ins", Name: "Sign-in history", Purpose: "Shows whether an application is in use.",
			Outcome: connector.LicenseRequired, Detail: "Demonstration: this is how a missing license looks. Everything else still works."},
	}
	if ctx.Err() != nil {
		checks = checks[:1]
		checks[0].Outcome, checks[0].Detail = connector.Failed, "Stopped before it finished."
	}
	return checks
}

const source = "Demonstration data"

// Discover implements connector.Discoverer.
func (c Connector) Discover(ctx context.Context, _ connector.Target, emit func(connector.Application) error) ([]connector.Gap, error) {
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	today := now().UTC().Truncate(24 * time.Hour)
	for _, a := range data(today) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := emit(a); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

func data(today time.Time) []connector.Application {
	cred := func(kind connector.CredentialKind, id, name string, from, until int) connector.Credential {
		return connector.Credential{Kind: kind, ExternalID: id, DisplayName: name, SourceCall: source,
			ValidFrom: today.AddDate(0, 0, from), ExpiresAt: today.AddDate(0, 0, until)}
	}
	saml := func(id, name, thumb string, from, until int, signing bool) connector.Credential {
		c := cred(connector.SAMLCertificate, id, name, from, until)
		c.Thumbprint, c.Signing = thumb, &signing
		return c
	}
	cert := cred(connector.Certificate, "demo-cred-4", "CN=warehouse-sync", -300, 65)
	cert.Thumbprint = "3F1C9A5E0B7D42868C11D5A0E9B2476F8A03C1D4"
	owner := func(id, name string) connector.Owner {
		return connector.Owner{ExternalID: id, DisplayName: name, SourceCall: source}
	}
	return []connector.Application{
		{Kind: "app_registration", ExternalID: "demo-app-1", AppID: "demo-client-1", DisplayName: "Payroll export (demo)", SourceCall: source,
			Owners:       []connector.Owner{owner("demo-user-1", "Demo Owner One")},
			Credentials:  []connector.Credential{cred(connector.ClientSecret, "demo-cred-1", "nightly job", -353, 12)},
			Dependencies: []connector.Dependency{{Kind: "application", Name: "Finance reports (demo)", Evidence: "Demonstration: granted access to this application."}}},
		{Kind: "app_registration", ExternalID: "demo-app-2", AppID: "demo-client-2", DisplayName: "Helpdesk bot (demo)", SourceCall: source,
			Credentials: []connector.Credential{
				cred(connector.ClientSecret, "demo-cred-2", "old", -735, -5),
				cred(connector.ClientSecret, "demo-cred-3", "new", -20, 345)}},
		{Kind: "app_registration", ExternalID: "demo-app-3", AppID: "demo-client-3", DisplayName: "Warehouse sync (demo)", SourceCall: source,
			Owners:       []connector.Owner{owner("demo-user-1", "Demo Owner One"), owner("demo-user-2", "")},
			Credentials:  []connector.Credential{cert},
			Dependencies: []connector.Dependency{{Kind: "application", Name: "Payroll export (demo)", TargetID: "demo-app-1", Evidence: "Demonstration: granted access to this application."}}},
		{Kind: "service_principal", ExternalID: "demo-app-4", AppID: "demo-client-4", DisplayName: "Travel booking (demo)", SourceCall: source,
			Attributes: map[string]string{"sign_on_mode": "saml"},
			Owners:     []connector.Owner{owner("demo-user-2", "")},
			Credentials: []connector.Credential{
				saml("demo-cred-5", "CN=Travel booking SSO", "A97D02E4C6F15B3890AC7721DE4B65F01938C7E2", -1068, 27, true),
				saml("demo-cred-6", "CN=Travel booking SSO", "0C44B1F72E9A6D5380E1BB97A2CF5D1364E08A7B", -3, 1092, false)}},
		{Kind: "service_principal", ExternalID: "demo-app-5", AppID: "demo-client-5", DisplayName: "Survey tool (demo)", SourceCall: source, ManagedByVendor: true},
	}
}
