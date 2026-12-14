package mynet

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/creds"
)

func TestDeviceFingerprintMatchesCredsAuthority(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	got := DeviceFingerprint()
	want := creds.DeviceFingerprint()
	if got == "" {
		t.Fatalf("expected non-empty device fingerprint")
	}
	if got != want {
		t.Fatalf("CLI fingerprint %q != creds authority %q", got, want)
	}
}

func TestBackClientRawNeverTrustsForeignCredentialFingerprint(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	var seenFP string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenFP = r.Header.Get("X-Device-Fingerprint")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	defer srv.Close()

	c := &backClient{
		base: srv.URL,
		cred: &Credential{
			Token:             "dummy-token-value",
			DeviceFingerprint: "foreign-machine-fingerprint-0000",
		},
		hc: srv.Client(),
	}
	if _, code, err := c.raw(http.MethodGet, "/api/v1/nodes", nil); err != nil || code != 200 {
		t.Fatalf("raw failed: code=%d err=%v", code, err)
	}
	want := creds.DeviceFingerprint()
	if seenFP != want {
		t.Fatalf("X-Device-Fingerprint=%q, want current host %q (must not trust copied credential fingerprint)", seenFP, want)
	}
	if seenFP == "foreign-machine-fingerprint-0000" {
		t.Fatalf("foreign credential fingerprint must never override host fingerprint")
	}
}
