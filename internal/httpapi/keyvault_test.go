package httpapi

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/tkingovr/keyphoenix/internal/connector/keyvault/keyvaultsim"
)

func TestKeyVaultConnectionFromStartToFinish(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(old)

	e := start(t)
	admin := e.setup()
	c := admin.must("POST", "/connections", m{"connector": "azure_key_vault", "name": "Production", "config": m{
		"tenant_id": keyvaultsim.TenantID, "client_id": keyvaultsim.ClientID, "subscription_id": keyvaultsim.Subscription}})
	path := "/connections/" + c["id"].(string)
	scan := func() m {
		admin.must("POST", path+"/scans", nil)
		if ran, err := e.runner.RunNext(context.Background()); err != nil || !ran {
			t.Fatal(ran, err)
		}
		return admin.must("GET", path+"/scans?limit=1", nil)["scans"].([]any)[0].(m)
	}
	expect := func(name, status string, missing float64) {
		t.Helper()
		if s := scan(); s["status"] != status || s["counts"].(m)["missing"] != missing {
			t.Errorf("%s: %v", name, s)
		}
	}

	if run := admin.must("POST", path+"/checks", nil); run["status"] != "failed" || !strings.Contains(fmt.Sprint(run), "Upload the certificate") {
		t.Errorf("before the certificate is uploaded: %v", run)
	}
	e.upload(admin, c["id"].(string), byState(c, "active"))
	e.vaults.Certificate = e.sim.Certificate
	if run := admin.must("POST", path+"/checks", nil); run["status"] != "connected" {
		t.Errorf("test: %v", run)
	}
	if s := scan(); s["status"] != "completed" || s["counts"].(m)["credentials"] != 6.0 || s["counts"].(m)["applications"] != 3.0 {
		t.Errorf("scan: %v", s)
	}

	// What the vaults hold is in the inventory, under its own types.
	found := admin.must("GET", "/credentials?kind=stored_secret&q=sql-password", nil)
	if list := found["credentials"].([]any); len(list) != 1 || list[0].(m)["application"].(m)["kind"] != "vault" || list[0].(m)["risk"].(m)["level"] != "critical" {
		t.Errorf("inventory: %v", found)
	}
	if keys := admin.must("GET", "/credentials?kind=key", nil); keys["total"] != 1.0 {
		t.Errorf("keys: %v", keys)
	}

	// Lost access must not look like deleted secrets, whichever way it is lost.
	pay, actions, data := e.vaults.Vaults[0], e.vaults.Actions, e.vaults.DataActions
	pay.Refuses = "ForbiddenByFirewall"
	expect("firewall", "partial", 0)
	pay.Refuses = ""
	e.vaults.Actions = nil
	expect("no role", "failed", 0)
	e.vaults.Actions, e.vaults.DataActions = actions, append(slices.Clone(data), "Microsoft.KeyVault/vaults/secrets/getSecret/action")
	expect("access to values", "failed", 0)
	e.vaults.DataActions = data

	// A secret that is really gone is noticed.
	pay.Items["secrets"] = pay.Items["secrets"][:2]
	expect("deleted secrets", "completed", 2)

	stored := e.dump()
	answers := fmt.Sprint(admin.must("GET", "/audit/events?limit=500", nil), admin.must("GET", path, nil))
	for name, text := range map[string]string{"database": stored, "log output": logs.String(), "API answers": answers} {
		for _, private := range []string{keyvaultsim.Canary, "PRIVATE KEY", "client_assertion"} {
			if strings.Contains(text, private) {
				t.Errorf("%s contains %q", name, private)
			}
		}
	}
	if !strings.Contains(stored, "sql-password") || !strings.Contains(stored, "contoso-payments.vault.azure.net") {
		t.Error("the search did not cover what the scan saved")
	}
}
