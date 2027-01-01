package config

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestLoad(t *testing.T) {
	good := map[string]string{
		"KEYPHOENIX_DATABASE_URL": "postgres://x",
		"KEYPHOENIX_MASTER_KEY":   base64.StdEncoding.EncodeToString(make([]byte, 32)),
	}
	cases := []struct {
		name, key, value, wantErr string
	}{
		{name: "defaults"},
		{"https", "KEYPHOENIX_PUBLIC_URL", "https://kp.example.com", ""},
		{"plain http on a network", "KEYPHOENIX_PUBLIC_URL", "http://kp.example.com", "must use https"},
		{"path", "KEYPHOENIX_PUBLIC_URL", "https://example.com/kp", "without a path"},
		{"short key", "KEYPHOENIX_MASTER_KEY", "c2hvcnQ=", "32 random bytes"},
		{"no database", "KEYPHOENIX_DATABASE_URL", "", "not set"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Load(func(k string) string {
				if k == tc.key {
					return tc.value
				}
				return good[k]
			})
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if c.SecureCookies() != (c.PublicURL.Scheme == "https") {
					t.Error("cookie security does not follow the public URL")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %v, want %q", err, tc.wantErr)
			}
			if tc.value != "" && tc.key == "KEYPHOENIX_MASTER_KEY" && strings.Contains(err.Error(), tc.value) {
				t.Error("error repeats the key")
			}
		})
	}
}

func TestLoadAlerts(t *testing.T) {
	mail := map[string]string{"KEYPHOENIX_SMTP_ADDRESS": "smtp.example.com:587", "KEYPHOENIX_SMTP_FROM": "kp@example.com"}
	for name, tc := range map[string]struct {
		base       map[string]string
		key, value string
		want       string
	}{
		"nothing":             {},
		"mail":                {base: mail},
		"implicit":            {base: mail, key: "KEYPHOENIX_SMTP_TLS", value: "implicit"},
		"no encryption":       {base: mail, key: "KEYPHOENIX_SMTP_TLS", value: "none", want: "never sent without encryption"},
		"no port":             {base: mail, key: "KEYPHOENIX_SMTP_ADDRESS", value: "smtp.example.com", want: "host and port"},
		"no sender":           {base: mail, key: "KEYPHOENIX_SMTP_FROM", want: "email address"},
		"header in sender":    {base: mail, key: "KEYPHOENIX_SMTP_FROM", value: "kp@example.com\r\nBcc: x@example.com", want: "email address"},
		"username alone":      {base: mail, key: "KEYPHOENIX_SMTP_USERNAME", value: "kp", want: "set both"},
		"sender alone":        {key: "KEYPHOENIX_SMTP_FROM", value: "kp@example.com", want: "KEYPHOENIX_SMTP_ADDRESS is not set"},
		"inside hosts":        {key: "KEYPHOENIX_WEBHOOK_INSIDE_HOSTS", value: "hooks.internal:443, 10.0.0.5:8443"},
		"inside without port": {key: "KEYPHOENIX_WEBHOOK_INSIDE_HOSTS", value: "hooks.internal", want: "host and port"},
	} {
		_, err := LoadAlerts(func(k string) string {
			if tc.key != "" && k == tc.key {
				return tc.value
			}
			return tc.base[k]
		})
		if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}
