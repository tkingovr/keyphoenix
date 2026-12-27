package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/tkingovr/keyphoenix/internal/connector/okta/oktasim"
	"github.com/tkingovr/keyphoenix/internal/selfcert"
)

// addKey gives the simulator a public key, as an administrator would in Okta.
func (e *env) addKey(p *person, connectionID string, cert m) {
	e.t.Helper()
	resp, err := p.http.Get(e.url + apiPrefix + "/connections/" + connectionID + "/certificates/" + cert["id"].(string))
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var body bytes.Buffer
	_, _ = body.ReadFrom(resp.Body)
	d := json.NewDecoder(&body)
	d.DisallowUnknownFields() // nothing but the public parts
	var key selfcert.JWK
	if err := d.Decode(&key); err != nil || resp.Header.Get("Content-Type") != "application/jwk+json" {
		e.t.Fatal(resp.Header, err)
	}
	e.okta.Key = &key
}

func TestOktaConnectionFromStartToFinish(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(old)

	e := start(t)
	admin := e.setup()
	config := m{"domain": oktasim.Domain, "client_id": oktasim.ClientID, "client_credentials": "true"}
	if status, _ := admin.call("POST", "/connections", m{"connector": "okta", "name": "Bad", "config": m{"domain": "169.254.169.254", "client_id": oktasim.ClientID}}); status != 422 {
		t.Errorf("an address that is not Okta: %d", status)
	}
	c := admin.must("POST", "/connections", m{"connector": "okta", "name": "Example", "config": config})
	id := c["id"].(string)
	path := "/connections/" + id
	scan := func() m {
		admin.must("POST", path+"/scans", nil)
		if ran, err := e.runner.RunNext(context.Background()); err != nil || !ran {
			t.Fatal(ran, err)
		}
		return admin.must("GET", path+"/scans?limit=1", nil)["scans"].([]any)[0].(m)
	}

	if run := admin.must("POST", path+"/checks", nil); run["status"] != "failed" || !strings.Contains(fmt.Sprint(run), "Add the public key") {
		t.Errorf("before the key is added: %v", run)
	}
	e.addKey(admin, id, byState(c, "active"))
	if run := admin.must("POST", path+"/checks", nil); run["status"] != "connected" {
		t.Errorf("test: %v", run)
	}
	if s := scan(); s["status"] != "completed" || s["counts"].(m)["credentials"] != 8.0 || s["counts"].(m)["applications"] != 8.0 {
		t.Errorf("scan: %v", s)
	}

	// Replace Keyphoenix's own key.
	c = admin.must("POST", path+"/certificates", nil)
	pending := byState(c, "pending")
	if status, _ := admin.call("POST", path+"/certificates/activate", nil); status != 422 {
		t.Errorf("activated a key that Okta does not know: %d", status)
	}
	e.addKey(admin, id, pending)
	if c = admin.must("POST", path+"/certificates/activate", nil); byState(c, "active")["id"] != pending["id"] {
		t.Errorf("after activation: %v", c["certificates"])
	}

	// Lost access must not look like deleted credentials, whichever way it is lost.
	for name, lose := range map[string]func(){
		"no role":                      func() { e.okta.Role = "" },
		"no client credentials":        func() { e.okta.NoClientCredentials = true },
		"permission to change instead": func() { e.okta.Scopes = append(e.okta.Scopes, "okta.apps.manage") },
	} {
		role, scopes := e.okta.Role, e.okta.Scopes
		lose()
		if s := scan(); s["status"] != "failed" || s["counts"].(m)["missing"] != 0.0 {
			t.Errorf("%s: %v", name, s)
		}
		e.okta.Role, e.okta.Scopes, e.okta.NoClientCredentials = role, scopes, false
	}

	stored := e.dump()
	answers := fmt.Sprint(admin.must("GET", "/audit/events?limit=500", nil), admin.must("GET", path, nil))
	for name, text := range map[string]string{"database": stored, "log output": logs.String(), "API answers": answers} {
		for _, private := range []string{"CANARY", "PRIVATE KEY", "client_assertion", "dpop+jwt"} {
			if strings.Contains(text, private) {
				t.Errorf("%s contains %q", name, private)
			}
		}
	}
	if !strings.Contains(stored, oktasim.Payroll) || !strings.Contains(stored, "payroll-current-key") {
		t.Error("the search did not cover what the scan saved")
	}
}
