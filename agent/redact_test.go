package main

import (
	"strings"
	"testing"
)

func TestRedactSensitiveMasksSecrets(t *testing.T) {
	cases := []struct {
		name     string
		in       string
		mustGone string
		unchanged bool
	}{
		{"password", `password=hunter2`, "hunter2", false},
		{"bearer", `Authorization: Bearer abc.def.ghi`, "abc.def.ghi", false},
		{"json token", `{"token":"s3cret"}`, "s3cret", false},
		{"pem", "-----BEGIN PRIVATE KEY-----\nABC\n-----END PRIVATE KEY-----", "ABC", false},
		{"plain", `normal log line`, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := redactSensitive(tc.in)
			if tc.unchanged {
				if got != tc.in {
					t.Fatalf("plain text changed: %q -> %q", tc.in, got)
				}
				return
			}
			if strings.Contains(got, tc.mustGone) {
				t.Fatalf("secret still visible in %q", got)
			}
			if !strings.Contains(got, "REDACTED") {
				t.Fatalf("expected REDACTED marker in %q", got)
			}
		})
	}
}

func TestRedactMapNested(t *testing.T) {
	in := map[string]any{
		"hostname":     "demo",
		"agent_secret": "keep-out",
		"nested": map[string]any{
			"password": "x",
			"ok":       "yes",
		},
		"note": "token=abc123xyz",
	}
	out := redactMap(in)
	if out["hostname"] != "demo" {
		t.Fatalf("hostname changed: %v", out["hostname"])
	}
	if out["agent_secret"] != "**REDACTED**" {
		t.Fatalf("agent_secret not redacted: %v", out["agent_secret"])
	}
	nested, _ := out["nested"].(map[string]any)
	if nested["password"] != "**REDACTED**" || nested["ok"] != "yes" {
		t.Fatalf("nested redact failed: %v", nested)
	}
	if note, _ := out["note"].(string); strings.Contains(note, "abc123xyz") {
		t.Fatalf("inline token not redacted: %q", note)
	}
	if redactMap(nil) != nil {
		t.Fatal("nil map should stay nil")
	}
}
