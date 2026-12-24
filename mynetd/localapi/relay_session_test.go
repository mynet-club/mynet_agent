package localapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func writeTestCredential(t *testing.T, home string, cred map[string]any) {
	t.Helper()
	confDir := filepath.Join(home, "conf")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatalf("mkdir conf: %v", err)
	}
	b, err := json.Marshal(cred)
	if err != nil {
		t.Fatalf("marshal cred: %v", err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "credential.json"), b, 0o600); err != nil {
		t.Fatalf("write cred: %v", err)
	}
}

func TestRelayInjectsLocalCredentialAndSingleFlightRefreshesOn401(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	writeTestCredential(t, home, map[string]any{
		"user_id":            "u-demo-1",
		"user_email":         "demo@example.invalid",
		"token":              "expired-access-token",
		"refresh_token":      "refresh-token-1",
		"tenant_id":          "9001",
		"device_fingerprint": "foreign-copied-fingerprint",
	})

	var refreshCalls atomic.Int32
	var seenFPs sync.Map
	var seenTenants sync.Map

	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Query().Get("path")
		seenFPs.Store(p, r.Header.Get("X-Device-Fingerprint"))
		if tid := r.Header.Get("X-Tenant-ID"); tid != "" {
			seenTenants.Store(p, tid)
		}
		if p == "/api/v1/auth/refresh-token" {
			refreshCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"data":{"auth_token":"fresh-access-token","refresh_token":"refresh-token-2","auth_token_expires_in":3600,"refresh_token_expires_in":86400}}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer fresh-access-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"success":false,"message":"expired"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"data":{"ok":true}}`))
	}))
	defer gw.Close()
	t.Setenv("MYNET_GATEWAYS", gw.URL)

	srv := NewServer(Config{})
	srv.DeviceFingerprint = func() string { return "local-host-fp-1234" }
	srv.MachineID = func() string { return "v1:0123456789abcdef0123456789abcdef" }
	var wg sync.WaitGroup
	errs := make(chan string, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/api/v1/relay?path=%2Fapi%2Fv1%2Fnodes", nil)
			rec := httptest.NewRecorder()
			srv.handleRelay(rec, req)
			if rec.Code != http.StatusOK {
				errs <- "unexpected status " + rec.Body.String()
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}

	if got := refreshCalls.Load(); got != 1 {
		t.Fatalf("expected single-flight refresh (1 call), got %d", got)
	}
	if fp, _ := seenFPs.Load("/api/v1/nodes"); fp != "local-host-fp-1234" {
		t.Fatalf("expected current host fingerprint, got %v", fp)
	}
	if fp, _ := seenFPs.Load("/api/v1/auth/refresh-token"); fp != "local-host-fp-1234" { // GUARD-OK 单测模拟指纹
		t.Fatalf("expected current host fingerprint on refresh, got %v", fp)
	}
	if tid, _ := seenTenants.Load("/api/v1/nodes"); tid != "9001" {
		t.Fatalf("expected tenant_id 9001 injected, got %v", tid)
	}
}

func TestWizardLoginNeverLeaksTokensToBrowser(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)

	srv := NewServer(Config{})
	srv.DeviceFingerprint = func() string { return "local-host-fp-5678" }
	srv.MachineID = func() string { return "v1:abcdef0123456789abcdef0123456789" }
	var saved LoginSession
	srv.SaveLoginSession = func(sess LoginSession) error {
		saved = sess
		return nil
	}
	srv.Relay = func(_ context.Context, method, backPath string, _ []byte) ([]byte, int, error) {
		if method != http.MethodPost || backPath != "/api/v1/auth/login" {
			t.Fatalf("unexpected relay call: %s %s", method, backPath)
		}
		return []byte(`{"success":true,"data":{"user":{"user_id":42,"name":"Demo User","email":"demo@example.invalid"},"tenant_id":9001,"auth_token":"secret-auth-tok-xyz","refresh_token":"secret-ref-tok-xyz","auth_token_expires_in":3600,"refresh_token_expires_in":86400}}`), 200, nil
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/wizard/login", bytes.NewBufferString(`{"email":"demo@example.invalid","password":"not-a-real-password"}`))
	rec := httptest.NewRecorder()
	srv.handleWizardLogin(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "secret-auth-tok-xyz") || strings.Contains(body, "secret-ref-tok-xyz") {
		t.Fatalf("wizard/login response leaked tokens: %s", body)
	}
	if saved.Token != "secret-auth-tok-xyz" || saved.DeviceFingerprint != "local-host-fp-5678" { // GUARD-OK 单测模拟令牌与指纹
		t.Fatalf("expected session saved with host fingerprint, got %+v", saved)
	}
}

func TestRelayRefreshFailsWhenCredentialSaveFails(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	writeTestCredential(t, home, map[string]any{
		"user_id":       "u-demo-1",
		"user_email":    "demo@example.invalid",
		"token":         "expired-access-token",
		"refresh_token": "refresh-token-1",
		"tenant_id":     "9001",
	})

	var nodeCalls atomic.Int32
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Query().Get("path")
		if p == "/api/v1/auth/refresh-token" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"data":{"auth_token":"fresh-access-token","refresh_token":"refresh-token-2","auth_token_expires_in":3600,"refresh_token_expires_in":86400}}`))
			return
		}
		nodeCalls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"success":false,"message":"expired"}`))
	}))
	defer gw.Close()
	t.Setenv("MYNET_GATEWAYS", gw.URL)

	srv := NewServer(Config{})
	srv.DeviceFingerprint = func() string { return "local-host-fp-1234" }
	srv.MachineID = func() string { return "v1:0123456789abcdef0123456789abcdef" }
	srv.saveRotation = func(*LoginSession) error {
		return os.ErrPermission
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/relay?path=%2Fapi%2Fv1%2Fnodes", nil)
	rec := httptest.NewRecorder()
	srv.handleRelay(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when rotated credential cannot be saved, got %d", rec.Code)
	}
	if nodeCalls.Load() != 1 {
		t.Fatalf("must not replay request with unsaved rotated token, got %d calls", nodeCalls.Load())
	}
}
