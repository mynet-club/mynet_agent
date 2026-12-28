package localapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func setupWizardMachineTestServer(t *testing.T, relay func(ctx context.Context, method, path string, body []byte) ([]byte, int, error)) *Server {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("MYNET_HOME", tmp)
	confDir := filepath.Join(tmp, "conf")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatal(err)
	}
	credJSON := `{"user_id":"1001","user_email":"dev@mynet.club","token":"1|secret-token-for-test","tenant_id":"9001"}`
	if err := os.WriteFile(filepath.Join(confDir, "credential.json"), []byte(credJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	s := NewServer(Config{Listen: "127.0.0.1:0"})
	s.MachineID = func() string { return "v1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }
	s.DeviceFingerprint = func() string { return "fp-test-1234" }
	s.Relay = relay
	return s
}

func TestWizardResolveMachineForwardsAndEnrichesMetadata(t *testing.T) {
	var gotPath string
	var gotBody map[string]any
	s := setupWizardMachineTestServer(t, func(_ context.Context, method, path string, body []byte) ([]byte, int, error) {
		gotPath = method + " " + path
		_ = json.Unmarshal(body, &gotBody)
		return []byte(`{"success":true,"data":{"resolution":"new_machine","matched":false,"candidates":{"unbound_precreated":[],"bound_devices":[]}}}`), 200, nil
	})

	s.Ops = func(argv []string) (any, error) {
		if strings.Join(argv, " ") != "config keys show --json" {
			t.Fatal(argv)
		}
		return map[string]any{"stdout": `{"mode":"online","has_private":true,"public_hex":"device-public"}`}, nil
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/wizard/resolve-machine", strings.NewReader(`{}`))
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if gotPath != "POST /api/v1/nodes/resolve-machine" {
		t.Fatalf("unexpected relay path: %s", gotPath)
	}
	if gotBody["public_key"] != "device-public" {
		t.Fatal("missing active public key")
	}
	if gotBody["machine_id"] != "v1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("unexpected machine_id sent: %#v", gotBody["machine_id"])
	}

	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	data, _ := resp["data"].(map[string]any)
	if data["tenant_id"] != "9001" {
		t.Fatalf("expected tenant_id=9001, got %#v", data["tenant_id"])
	}
	if data["machine_id"] != "v1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("expected machine_id echoed in data, got %#v", data["machine_id"])
	}
}

func TestWizardBindMachineAndAutoCreate(t *testing.T) {
	var calls []string
	s := setupWizardMachineTestServer(t, func(_ context.Context, method, path string, body []byte) ([]byte, int, error) {
		calls = append(calls, method+" "+path)
		if strings.HasSuffix(path, "/auto-create") {
			var payload map[string]any
			if json.Unmarshal(body, &payload) != nil || payload["device_os"] != runtime.GOOS {
				t.Fatal("auto-create must include the daemon OS")
			}
		}
		if strings.HasSuffix(path, "/bind-machine") {
			return []byte(`{"success":true,"data":{"migrated":true,"node":{"node_id":6033913161170581}}}`), 200, nil
		}
		return []byte(`{"success":true,"data":{"created":true,"ip_pool_created":true,"node":{"node_id":6033913161170582,"node_ip":"10.0.0.10"}}}`), 201, nil
	})

	// 1. bind-machine
	req1 := httptest.NewRequest(http.MethodPost, "/api/v1/wizard/bind-machine", strings.NewReader(`{"node_id":"6033913161170581","force":true}`))
	rec1 := httptest.NewRecorder()
	s.mux.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("bind-machine status=%d body=%s", rec1.Code, rec1.Body.String())
	}

	if s.BindingRevision() != 1 {
		t.Fatal("successful bind must release a paused startup")
	}

	// 2. auto-create
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/wizard/auto-create", strings.NewReader(`{"node_name":"Office-Mac"}`))
	rec2 := httptest.NewRecorder()
	s.mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusCreated {
		t.Fatalf("auto-create status=%d body=%s", rec2.Code, rec2.Body.String())
	}

	if len(calls) != 2 || calls[0] != "POST /api/v1/nodes/6033913161170581/bind-machine" || calls[1] != "POST /api/v1/nodes/auto-create" {
		t.Fatalf("unexpected relay calls: %#v", calls)
	}
}

func TestSeparateMachineRequiresCloudConfirmation(t *testing.T) {
	const old = "v1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const next = "v1:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	calls, commits := 0, 0
	s := setupWizardMachineTestServer(t, func(_ context.Context, _, _ string, b []byte) ([]byte, int, error) {
		calls++
		var payload map[string]any
		if json.Unmarshal(b, &payload) != nil || payload["machine_id"] != next {
			t.Fatal("used original identity")
		}
		if calls == 1 {
			return []byte(`{"success":false}`), 409, nil
		}
		return []byte(`{"success":true,"data":{"node":{"node_id":123,"machine_id":"` + next + `"}}}`), 201, nil
	})
	s.PrepareSeparateMachine = func() (string, func() error, error) { return next, func() error { commits++; return nil }, nil }
	for _, code := range []int{409, 201} {
		rec := httptest.NewRecorder()
		s.mux.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/wizard/auto-create", strings.NewReader(`{"node_name":"clone","separate_from":"`+old+`"}`)))
		if rec.Code != code || commits != calls-1 {
			t.Fatalf("code=%d commits=%d calls=%d", rec.Code, commits, calls)
		}
	}
}

func TestWizardDeploymentConflictCannotBeForced(t *testing.T) {
	const old = "v1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const next = "v1:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	commits := 0
	status := 409
	s := setupWizardMachineTestServer(t, func(_ context.Context, _, _ string, body []byte) ([]byte, int, error) {
		var payload map[string]any
		if json.Unmarshal(body, &payload) != nil || payload["force"] != false || payload["machine_id"] != next {
			t.Fatal("unsafe deployment payload")
		}
		if status == 409 {
			return []byte(`{"success":false,"error_code":"NODE_ONLINE_DEPLOYMENT_BLOCKED"}`), 409, nil
		}
		return []byte(`{"success":true,"data":{"node":{"node_id":123,"machine_id":"` + next + `"}}}`), 200, nil
	})
	s.PrepareSeparateMachine = func() (string, func() error, error) { return next, func() error { commits++; return nil }, nil }
	for _, tc := range []struct {
		id            string
		want, commits int
	}{{"123", 409, 0}, {"456", 502, 0}, {"123", 200, 1}} {
		rec := httptest.NewRecorder()
		s.mux.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/wizard/bind-machine", strings.NewReader(`{"node_id":"`+tc.id+`","force":true,"separate_from":"`+old+`"}`)))
		if rec.Code != tc.want || commits != tc.commits {
			t.Fatalf("unexpected status %d commits %d", rec.Code, commits)
		}
		status = 200
	}
}

func TestBindConnectPinsTarget(t *testing.T) {
	for _, tc := range []struct {
		cloud, tenant string
		code, count   int
	}{{"46", "9001", 502, 0}, {"45", "9002", 400, 3}, {"45", "9001", 200, 9}} {
		calls := 0
		binds := 0
		s := setupWizardMachineTestServer(t, func(_ context.Context, method, path string, body []byte) ([]byte, int, error) {
			binds++
			if path != "/api/v1/nodes/45/bind-machine" || method != "POST" {
				t.Fatal("unexpected binding")
			}
			return []byte(`{"success":true,"data":{"node":{"node_id":` + tc.cloud + `}}}`), 200, nil
		})
		s.Ops = func(args []string) (any, error) {
			calls++
			if calls == 1 && strings.Join(args, " ") != "config status --json" {
				t.Fatal("expected switch snapshot")
			}
			if calls == 2 && strings.Join(args, " ") != "setup --online --tenant 9001 --node-id 45" {
				t.Fatal("setup target changed")
			}
			if calls == 3 {
				return opsOut(`{"mode":"online","initialized":true,"active":{"node_id":"45","tenant_id":"` + tc.tenant + `","driver":"gnb"}}`), nil
			}
			return opsOut("{}"), nil
		}
		rec := httptest.NewRecorder()
		s.mux.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/wizard/bind-connect", strings.NewReader(`{"node_id":"45"}`)))
		if binds != 1 || rec.Code != tc.code || calls != tc.count {
			t.Fatalf("binds=%d code=%d ops=%d", binds, rec.Code, calls)
		}
	}
}
