package connector

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type fake struct {
	d    Descriptor
	apps []Application
}

func (f fake) Describe() Descriptor                  { return f.d }
func (f fake) Check(context.Context, Target) []Check { return nil }
func (f fake) Discover(_ context.Context, _ Target, emit func(Application) error) ([]Gap, error) {
	for _, a := range f.apps {
		if err := emit(a); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

func declare(levels map[Capability]Level, kinds ...CredentialKind) Descriptor {
	d := Descriptor{ID: "fake", Name: "Fake"}
	for _, k := range Kinds {
		for _, c := range Capabilities {
			s := Support{k, c, Unavailable, "test"}
			for _, want := range kinds {
				if l, ok := levels[c]; ok && k == want {
					s.Level = l
				}
			}
			d.Capabilities = append(d.Capabilities, s)
		}
	}
	return d
}

func TestRegistryRefusesWriteCapabilities(t *testing.T) {
	for _, c := range []Capability{Create, Rotate, Revoke} {
		for _, l := range []Level{Supported, Partial} {
			_, err := NewRegistry(fake{d: declare(map[Capability]Level{c: l}, ClientSecret)})
			if err == nil || !strings.Contains(err.Error(), "read-only") {
				t.Errorf("%s %s: %v", l, c, err)
			}
		}
		if _, err := NewRegistry(fake{d: declare(map[Capability]Level{c: Guided}, ClientSecret)}); err != nil {
			t.Errorf("guided %s refused: %v", c, err)
		}
	}
}

func TestRegistryNeedsCompleteDeclaration(t *testing.T) {
	d := declare(nil)
	d.Capabilities = d.Capabilities[1:]
	if _, err := NewRegistry(fake{d: d}); err == nil {
		t.Error("a missing capability was accepted")
	}
}

func TestDiscoverHoldsConnectorToDeclaration(t *testing.T) {
	app := func(a Application) []Application {
		a.Kind, a.ExternalID, a.SourceCall = "app_registration", "1", "GET /x"
		return []Application{a}
	}
	secret := Credential{Kind: ClientSecret, ExternalID: "k", SourceCall: "GET /x"}
	cert := Credential{Kind: Certificate, ExternalID: "k", SourceCall: "GET /x"}
	yes := true
	badSigning := secret
	badSigning.Signing = &yes
	cases := []struct {
		name   string
		levels map[Capability]Level
		apps   []Application
		ok     bool
	}{
		{"declared kind", map[Capability]Level{Discovery: Supported}, app(Application{Credentials: []Credential{secret}}), true},
		{"undeclared kind", map[Capability]Level{Discovery: Supported}, app(Application{Credentials: []Credential{cert}}), false},
		{"undeclared dependencies", map[Capability]Level{Discovery: Supported}, app(Application{Dependencies: []Dependency{{Kind: "other", Name: "n", Evidence: "e"}}}), false},
		{"no discovery", nil, app(Application{}), false},
		{"signing secret", map[Capability]Level{Discovery: Supported}, app(Application{Credentials: []Credential{badSigning}}), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, err := NewRegistry(fake{declare(tc.levels, ClientSecret), tc.apps})
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			_, err = r.Discover(context.Background(), "fake", Target{}, func(Application) error { n++; return nil })
			if (err == nil) != tc.ok || (n == 1) != tc.ok {
				t.Fatalf("error %v, %d records", err, n)
			}
			if tc.name == "undeclared kind" && !errors.Is(err, ErrCapability) {
				t.Errorf("error %v is not ErrCapability", err)
			}
		})
	}
}

func TestStatus(t *testing.T) {
	for _, tc := range []struct {
		want   string
		checks []Check
	}{
		{"failed", nil},
		{"connected", []Check{{Required: true, Outcome: Passed}, {Outcome: Skipped}}},
		{"limited", []Check{{Required: true, Outcome: Passed}, {Outcome: MissingPermission}}},
		{"limited", []Check{{Required: true, Outcome: Attention}}},
		{"failed", []Check{{Required: true, Outcome: Skipped}}},
		{"failed", []Check{{Required: true, Outcome: MissingPermission}}},
	} {
		if got := Status(tc.checks); got != tc.want {
			t.Errorf("Status(%v) = %s, want %s", tc.checks, got, tc.want)
		}
	}
}

// Settings that are not GUIDs need a rule, or free text could hold a secret.
func TestTextSettingsNeedARule(t *testing.T) {
	d := declare(nil)
	d.Fields = []Field{{Key: "id", Label: "ID", Format: "text", Example: "abc", Valid: func(s string) bool { return s == "aBc" }}, {Key: "host", Label: "Host", Format: "host", Example: "a.example"}}
	if _, err := NewRegistry(fake{d: d}); err == nil {
		t.Error("a host without a rule was accepted")
	}
	d.Fields = d.Fields[:1]
	if _, err := NewRegistry(fake{d: d}); err != nil {
		t.Error(err)
	}
	if got, err := CleanConfig(d, map[string]string{"id": " aBc "}); err != nil || got["id"] != "aBc" {
		t.Errorf("%v %v", got, err)
	}
	if _, err := CleanConfig(d, map[string]string{"id": "canary"}); err == nil || strings.Contains(err.Error(), "canary") {
		t.Errorf("refusal: %v", err)
	}
}

func TestCleanConfig(t *testing.T) {
	d := Descriptor{Fields: []Field{{Key: "id", Label: "ID", Format: "guid", Required: true}, {Key: "on", Label: "On", Format: "boolean"}}}
	got, err := CleanConfig(d, map[string]string{"id": " 7A9C1B7E-0000-4000-8000-1234567890AB "})
	if err != nil || got["id"] != "7a9c1b7e-0000-4000-8000-1234567890ab" {
		t.Fatal(got, err)
	}
	for _, in := range []map[string]string{{}, {"id": "canary"}, {"id": got["id"], "on": "canary"}, {"id": got["id"], "canary": "x"}} {
		if _, err := CleanConfig(d, in); err == nil || strings.Contains(err.Error(), "canary") {
			t.Errorf("CleanConfig(%v): %v", in, err)
		}
	}
}
