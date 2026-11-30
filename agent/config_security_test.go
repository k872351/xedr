package main

import "testing"

func TestValidateServerURL(t *testing.T) {
	if err := validateServerURL("https://edr.example/api"); err != nil {
		t.Fatalf("https ok: %v", err)
	}
	if err := validateServerURL("http://127.0.0.1:8100"); err != nil {
		t.Fatalf("http ok: %v", err)
	}
	for _, bad := range []string{"", "ftp://x", "file:///etc/passwd", "javascript:alert(1)", "edr.local"} {
		if err := validateServerURL(bad); err == nil {
			t.Fatalf("expected reject for %q", bad)
		}
	}
}
