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
	"testing"

	"github.com/mynet-club/mynet_agent/shared/creds"
)

func seedP69Credential(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	if err := os.MkdirAll(filepath.Join(home, "conf"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := creds.SaveCredential(&creds.Credential{
		UserID:   "u1",
		TenantID: "t1",
		Token:    "tok-valid",
	}); err != nil {
		t.Fatal(err)
	}
}

func TestBindConnectSupportsSeparateFromAndPrivateKeyViaStdin(t *testing.T) {
	seedP69Credential(t)
	srv := NewServer(Config{})
	srv.MachineID = func() string { return "old-machine" }
	committed := false
	srv.PrepareSeparateMachine = func() (string, func() error, error) {
		return "new-machine", func() error {
			committed = true
			return nil
		}, nil
	}
	srv.Relay = func(ctx context.Context, method, backPath string, body []byte) ([]byte, int, error) {
		if backPath != "/api/v1/nodes/1001/bind-machine" {
			t.Fatalf("unexpected relay path: %s", backPath)
		}
		return []byte(`{"success":true,"data":{"node":{"node_id":"1001","machine_id":"new-machine"}}}`), 200, nil
	}
	var stdinArgv []string
	var stdinPayload string
	srv.ExecStdin = func(argv []string, stdin string) (map[string]any, error) {
		stdinArgv = append([]string(nil), argv...)
		stdinPayload = stdin
		return map[string]any{"stdout": `{"ok":true}`}, nil
	}
	srv.Ops = func(argv []string) (any, error) {
		if len(argv) >= 2 && argv[0] == "config" && argv[1] == "status" {
			return map[string]any{"stdout": `{"initialized":true,"mode":"online","active":{"tenant_id":"t1","node_id":"1001","driver":"gnb"}}`}, nil
		}
		return map[string]any{"stdout": `{"ok":true}`}, nil
	}

	secretHex := strings.Repeat("ab", 32)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/wizard/deploy-connect", bytes.NewBufferString(`{
		"node_id": "1001",
		"separate_from": "old-machine",
		"private_hex": "`+secretHex+`"
	}`))
	rec := httptest.NewRecorder()
	srv.mux.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	if !committed {
		t.Fatalf("expected separate machine identity committed")
	}
	if strings.TrimSpace(stdinPayload) != secretHex {
		t.Fatalf("expected private key delivered via stdin, got %q", stdinPayload)
	}
	for _, a := range stdinArgv {
		if strings.Contains(a, secretHex) {
			t.Fatalf("private key leaked into argv: %v", stdinArgv)
		}
	}
}

func TestWizardAutoCreateWithConnectRunsAtomically(t *testing.T) {
	seedP69Credential(t)
	srv := NewServer(Config{})
	srv.MachineID = func() string { return "m-1" }
	srv.Relay = func(ctx context.Context, method, backPath string, body []byte) ([]byte, int, error) {
		return []byte(`{"success":true,"data":{"created":true,"node":{"node_id":"2002","node_ip":"10.1.0.2","machine_id":"m-1"}}}`), 200, nil
	}
	srv.Ops = func(argv []string) (any, error) {
		if len(argv) >= 2 && argv[0] == "config" && argv[1] == "status" {
			return map[string]any{"stdout": `{"initialized":true,"mode":"online","active":{"tenant_id":"t1","node_id":"2002","driver":"gnb"}}`}, nil
		}
		return map[string]any{"stdout": `{"ok":true}`}, nil
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/wizard/create-connect", bytes.NewBufferString(`{"node_name":"Mac","connect":true}`))
	rec := httptest.NewRecorder()
	srv.mux.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["success"] != true || resp["stage"] != "started" {
		t.Fatalf("expected started atomic auto-create, got %#v", resp)
	}
	data, _ := resp["data"].(map[string]any)
	node, _ := data["node"].(map[string]any)
	if node["node_id"] != "2002" {
		t.Fatalf("expected node_id 2002 in response data, got %#v", resp["data"])
	}
}

func TestConfigActiveConnectModeAndDeprecatedNodesSwitch(t *testing.T) {
	seedP69Credential(t)
	srv := NewServer(Config{})
	srv.Ops = func(argv []string) (any, error) {
		if len(argv) >= 2 && argv[0] == "config" && argv[1] == "status" {
			return map[string]any{"stdout": `{"initialized":true,"mode":"online","active":{"tenant_id":"t1","node_id":"3003","driver":"gnb"}}`}, nil
		}
		return map[string]any{"stdout": `{"ok":true}`}, nil
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/config/activate-connect", bytes.NewBufferString(`{"tenant":"t1","node":"3003","connect":true,"vpn_type":"gnb"}`))
	rec := httptest.NewRecorder()
	srv.mux.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("expected 200 for /config/active connect mode, got %d body=%s", rec.Code, rec.Body.String())
	}

	// #11: /api/v1/nodes/switch explicitly marked deprecated UI-focus-only.
	sreq := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/switch", bytes.NewBufferString(`{"node_id":"3003"}`))
	srec := httptest.NewRecorder()
	srv.handleNodesSwitch(srec, sreq)
	if srec.Code != 200 {
		t.Fatalf("expected 200, got %d", srec.Code)
	}
	if srec.Header().Get("Deprecation") != "true" {
		t.Fatalf("expected Deprecation: true header, got %q", srec.Header().Get("Deprecation"))
	}
	var sresp map[string]any
	_ = json.Unmarshal(srec.Body.Bytes(), &sresp)
	sdata, _ := sresp["data"].(map[string]any)
	if sdata["deprecated"] != true || sdata["scope"] != "ui_focus_only" || sdata["replacement"] != "/api/v1/config/active" {
		t.Fatalf("unexpected deprecation payload: %#v", sdata)
	}
}
