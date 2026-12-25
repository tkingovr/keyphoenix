// Package connectortest holds the tests every connector must pass.
package connectortest

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/tkingovr/keyphoenix/internal/connector"
)

// Run tests a connector against its own declaration. The target must be one
// that the connector can reach.
func Run(t *testing.T, c connector.Connector, target connector.Target) {
	ctx := context.Background()
	d := c.Describe()
	reg, err := connector.NewRegistry(c)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("settings", func(t *testing.T) {
		if _, err := connector.CleanConfig(d, target.Config); err != nil {
			t.Errorf("valid settings refused: %v", err)
		}
		if _, err := connector.CleanConfig(d, map[string]string{"client_secret": "x"}); err == nil {
			t.Error("unknown setting accepted")
		}
	})

	t.Run("checks", func(t *testing.T) {
		checks := c.Check(ctx, target)
		if s := connector.Status(checks); s == "failed" {
			t.Errorf("a reachable target reports %s", s)
		}
		seen := map[string]bool{}
		for _, ch := range checks {
			if ch.ID == "" || ch.Name == "" || ch.Purpose == "" || ch.Outcome == "" || ch.Detail == "" {
				t.Errorf("incomplete check %+v", ch)
			}
			if seen[ch.ID] {
				t.Errorf("check %s reported twice", ch.ID)
			}
			seen[ch.ID] = true
		}
	})

	t.Run("cancellation", func(t *testing.T) {
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if s := connector.Status(c.Check(cancelled, target)); s != "failed" {
			t.Errorf("a cancelled check reports %s", s)
		}
	})

	t.Run("discovery", func(t *testing.T) {
		scan := func() (apps []connector.Application, err error) {
			_, err = reg.Discover(ctx, d.ID, target, func(a connector.Application) error { apps = append(apps, a); return nil })
			return apps, err
		}
		declared := slices.ContainsFunc(connector.Kinds, func(k connector.CredentialKind) bool {
			return d.Level(k, connector.Discovery) != connector.Unavailable
		})
		first, err := scan()
		if !declared {
			if !errors.Is(err, connector.ErrCapability) {
				t.Errorf("undeclared discovery ran: %v", err)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		found := map[connector.CredentialKind]bool{}
		ids := map[string]bool{}
		for _, a := range first {
			if ids[a.Kind+a.ExternalID] {
				t.Errorf("application %s listed twice", a.ExternalID)
			}
			ids[a.Kind+a.ExternalID] = true
			for _, cr := range a.Credentials {
				found[cr.Kind] = true
			}
		}
		for _, k := range connector.Kinds {
			if d.Level(k, connector.Discovery) == connector.Supported && !found[k] {
				t.Errorf("declares discovery of %s but found none", k)
			}
		}
		second, err := scan()
		if err != nil {
			t.Fatal(err)
		}
		a, _ := json.Marshal(first)
		b, _ := json.Marshal(second)
		if !reflect.DeepEqual(a, b) {
			t.Error("two scans of an unchanged target differ")
		}
		stop := errors.New("stop")
		if _, err := reg.Discover(ctx, d.ID, target, func(connector.Application) error { return stop }); !errors.Is(err, stop) {
			t.Errorf("discovery carried on after an error: %v", err)
		}
	})
}
