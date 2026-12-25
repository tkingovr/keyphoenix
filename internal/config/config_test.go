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
