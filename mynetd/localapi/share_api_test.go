package localapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestShareOpenHTTPContract(t *testing.T) {
	// 405 Method Not Allowed
	s := NewServer(Config{})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/share/open", nil)
	rec := httptest.NewRecorder()
	s.handleShareOpen(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET expected 405, got %d", rec.Code)
	}

	// 503 Service Unavailable (no executor)
	s.Ops = nil
	req = httptest.NewRequest(http.MethodPost, "/api/v1/share/open", nil)
	rec = httptest.NewRecorder()
	s.handleShareOpen(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil Ops expected 503, got %d", rec.Code)
	}

	// 200 OK with stdout JSON envelope (legacy Ops shape)
	s.Ops = func(argv []string) (any, error) {
		if len(argv) != 2 || argv[0] != "share" || argv[1] != "open" {
			t.Fatalf("unexpected argv: %v", argv)
		}
		return map[string]any{
			"argv":   argv,
			"bin":    "/opt/mynet/bin/mynet",
			"stderr": "INTERNAL_SECRET_STDERR_MARKER",
			"stdout": `{"opened":true,"path":"/Users/alice/MyNetShare"}`,
		}, nil
	}
	req = httptest.NewRequest(http.MethodPost, "/api/v1/share/open", nil)
	rec = httptest.NewRecorder()
	s.handleShareOpen(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, forbidden := range []string{"INTERNAL_SECRET_STDERR_MARKER", "/opt/mynet/bin/mynet", `"argv"`, `"bin"`, `"stderr"`} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("H05 leaked internal field %q in %s", forbidden, body)
		}
	}

	// 422 on executor failure with structured reason_code and zero leakage
	s.Ops = func(argv []string) (any, error) {
		return map[string]any{
			"argv":   []string{"SECRET_ARGV_TOKEN"},
			"bin":    "/secret/bin",
			"stderr": "SECRET_STDERR_TOKEN",
			"stdout": `{"opened":false,"error_code":"SHARE_NO_DESKTOP_SESSION","message":"未检测到桌面会话","retryable":false}`,
		}, errors.New("exit status 1")
	}
	req = httptest.NewRequest(http.MethodPost, "/api/v1/share/open", nil)
	rec = httptest.NewRecorder()
	s.handleShareOpen(rec, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422, got %d", rec.Code)
	}
	body = rec.Body.String()
	if strings.Contains(body, "SECRET_") || strings.Contains(body, "exit status 1") {
		t.Fatalf("H05 leaked internal info in error response: %s", body)
	}
	var errResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
		t.Fatal(err)
	}
	if errResp["reason_code"] != "SHARE_NO_DESKTOP_SESSION" {
		t.Fatalf("unexpected reason_code: %+v", errResp)
	}
}

// TestShareConfigGetRejectsFailedOrMalformedOps verifies H04: GET /api/v1/share/config
// MUST NOT silently fall back to local cache and return 200 when Ops fails or returns malformed output.
func TestShareConfigGetRejectsFailedOrMalformedOps(t *testing.T) {
	cases := []struct {
		name string
		ops  func([]string) (any, error)
	}{
		{
			name: "ops error",
			ops: func([]string) (any, error) {
				return map[string]any{"stderr": "SENTINEL_STDERR", "bin": "/SENTINEL_BIN"}, errors.New("exit status 1")
			},
		},
		{
			name: "empty stdout",
			ops: func([]string) (any, error) {
				return map[string]any{"stdout": ""}, nil
			},
		},
		{
			name: "invalid json",
			ops: func([]string) (any, error) {
				return map[string]any{"stdout": "{bad-json"}, nil
			},
		},
		{
			name: "missing required fields",
			ops: func([]string) (any, error) {
				return map[string]any{"stdout": `{"enabled":true}`}, nil
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := NewServer(Config{})
			s.Ops = tc.ops
			req := httptest.NewRequest(http.MethodGet, "/api/v1/share/config", nil)
			rec := httptest.NewRecorder()
			s.handleShareConfig(rec, req)
			if rec.Code != http.StatusUnprocessableEntity {
				t.Fatalf("expected 422, got %d body=%s", rec.Code, rec.Body.String())
			}
			body := rec.Body.String()
			if strings.Contains(body, "SENTINEL_") || strings.Contains(body, "exit status 1") {
				t.Fatalf("leaked internal marker in %s", body)
			}
		})
	}
}

// TestShareAllEndpointsRedactionAndGuidance verifies H05 across config, serve, mount, and open.
func TestShareAllEndpointsRedactionAndGuidance(t *testing.T) {
	forbidden := []string{"SENTINEL_ARGV", "SENTINEL_BIN", "SENTINEL_STDERR", "SENTINEL_PASS", "exit status 1"}
	assertClean := func(t *testing.T, label, body string) {
		t.Helper()
		for _, tok := range forbidden {
			if strings.Contains(body, tok) {
				t.Fatalf("%s leaked %q in %s", label, tok, body)
			}
		}
	}

	// 1. PUT /api/v1/share/config failure
	s := NewServer(Config{})
	s.Ops = func([]string) (any, error) {
		return map[string]any{
			"argv":   []string{"SENTINEL_ARGV"},
			"bin":    "/SENTINEL_BIN",
			"stderr": "SENTINEL_STDERR",
			"stdout": `{"enabled":false,"allow_friends":true,"path":"/Users/alice/MyNetShare","running":false,"error_code":"SHARE_CONFIG_FAILED","guidance":"目录不可写"}`,
		}, errors.New("exit status 1")
	}
	req := httptest.NewRequest(http.MethodPut, "/api/v1/share/config", bytes.NewBufferString(`{"path":"/Users/alice/MyNetShare"}`))
	rec := httptest.NewRecorder()
	s.handleShareConfig(rec, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("config PUT expected 422, got %d", rec.Code)
	}
	assertClean(t, "config PUT", rec.Body.String())
	if !strings.Contains(rec.Body.String(), "目录不可写") {
		t.Fatalf("config PUT lost guidance: %s", rec.Body.String())
	}

	// 2. POST /api/v1/share/serve failure preserves error_code & guidance
	s.Ops = func([]string) (any, error) {
		return map[string]any{
			"argv":   []string{"SENTINEL_ARGV"},
			"bin":    "/SENTINEL_BIN",
			"stderr": "SENTINEL_STDERR",
			"stdout": `{"enabled":true,"allow_friends":true,"path":"/Users/alice/MyNetShare","running":false,"error_code":"MACOS_SHARING_PERMISSION_REQUIRED","guidance":"请在系统设置中开启文件共享"}`,
		}, errors.New("exit status 1")
	}
	req = httptest.NewRequest(http.MethodPost, "/api/v1/share/serve", bytes.NewBufferString(`{"action":"start","vip":"10.244.0.10"}`))
	rec = httptest.NewRecorder()
	s.handleShareServe(rec, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("serve POST expected 422, got %d", rec.Code)
	}
	assertClean(t, "serve POST", rec.Body.String())
	if !strings.Contains(rec.Body.String(), "MACOS_SHARING_PERMISSION_REQUIRED") || !strings.Contains(rec.Body.String(), "请在系统设置中开启文件共享") {
		t.Fatalf("serve POST lost error_code/guidance: %s", rec.Body.String())
	}

	// 3. POST /api/v1/share/mount passes password via stdin (--creds-stdin), never argv, and strips internal markers
	s.ExecStdin = func(argv []string, stdin string) (map[string]any, error) {
		for _, a := range argv {
			if a == "--pass" || strings.Contains(a, "SENTINEL_PASS") {
				t.Fatalf("password leaked into argv: %v", argv)
			}
		}
		if !strings.Contains(stdin, "SENTINEL_PASS") {
			t.Fatalf("expected password in stdin payload")
		}
		return map[string]any{
			"argv":   []string{"share", "mount", "--creds-stdin"},
			"bin":    "/SENTINEL_BIN",
			"stderr": "SENTINEL_STDERR",
			"stdout": `{"mounted":false,"error_code":"SHARE_AUTH_DENIED","guidance":"凭据被拒绝"}`,
		}, errors.New("exit status 1")
	}
	req = httptest.NewRequest(http.MethodPost, "/api/v1/share/mount", bytes.NewBufferString(`{"vip":"10.244.0.22","share_name":"MyNetShare","username":"u","password":"SENTINEL_PASS"}`))
	rec = httptest.NewRecorder()
	s.handleShareMount(rec, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("mount POST expected 422, got %d", rec.Code)
	}
	assertClean(t, "mount POST", rec.Body.String())
}

// TestShareSharedContractFixturesV1 verifies H08 against the shared versioned JSON fixture
// used by both mynet_agent and mynet_gui.
func TestShareSharedContractFixturesV1(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "share_contract_v1.json"))
	if err != nil {
		t.Fatalf("read shared fixture: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal shared fixture: %v", err)
	}
	if doc["schema_version"] != "share-contract-v1" {
		t.Fatalf("unexpected schema_version: %v", doc["schema_version"])
	}

	// Config DTO and legacy stdout must produce equivalent validated DTO
	dtoWrap := doc["config_dto_success"].(map[string]any)["data"]
	legWrap := doc["config_legacy_stdout_success"].(map[string]any)["data"]
	p1, err := unwrapShareOpsOutput(dtoWrap)
	if err != nil {
		t.Fatalf("unwrap dto: %v", err)
	}
	p2, err := unwrapShareOpsOutput(legWrap)
	if err != nil {
		t.Fatalf("unwrap legacy: %v", err)
	}
	v1, err := validateShareDTO("config", p1)
	if err != nil {
		t.Fatalf("validate dto: %v", err)
	}
	v2, err := validateShareDTO("config", p2)
	if err != nil {
		t.Fatalf("validate legacy: %v", err)
	}
	if v1["path"] != v2["path"] || v1["running"] != v2["running"] || v1["enabled"] != v2["enabled"] {
		t.Fatalf("H04/H08 mismatch between dto and legacy: %+v vs %+v", v1, v2)
	}

	// Invalid payloads must all be rejected
	invalids := doc["invalid_payloads"].([]any)
	for i, item := range invalids {
		data := item.(map[string]any)["data"]
		if parsed, err := unwrapShareOpsOutput(data); err == nil {
			if _, verr := validateShareDTO("config", parsed); verr == nil {
				t.Fatalf("invalid_payloads[%d] unexpectedly accepted: %+v", i, data)
			}
		}
	}
}

func TestUnwrapShareOpsOutputRejectsMalformed(t *testing.T) {
	badInputs := []any{
		nil,
		"scalar",
		42,
		map[string]any{"stdout": ""},
		map[string]any{"stdout": "not-json"},
		map[string]any{"stdout": "[]"},
		map[string]any{"stdout": "123"},
	}
	for i, in := range badInputs {
		if _, err := unwrapShareOpsOutput(in); err == nil {
			t.Fatalf("case %d (%#v): expected error, got nil", i, in)
		}
	}

	// Direct DTO strips internal envelope keys
	got, err := unwrapShareOpsOutput(map[string]any{
		"opened": true,
		"path":   "/tmp/ok",
		"argv":   []string{"secret"},
		"stderr": "secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, leaked := got["argv"]; leaked {
		t.Fatalf("argv leaked from direct DTO: %+v", got)
	}
	if _, leaked := got["stderr"]; leaked {
		t.Fatalf("stderr leaked from direct DTO: %+v", got)
	}
	if _, err := validateShareDTO("config", map[string]any{"enabled": true}); err == nil {
		t.Fatalf("expected missing required fields error for config")
	}
	if _, err := validateShareDTO("mount", map[string]any{"url": "smb://10.0.0.1/s"}); err == nil {
		t.Fatalf("expected missing mounted field error")
	}
	if _, err := validateShareDTO("open", map[string]any{"path": "/tmp"}); err == nil {
		t.Fatalf("expected missing opened field error")
	}
}

// dd749fe reads mount.data.mounted directly and config/serve via unwrapShareData.
func TestShareLegacyGUIHTTPReplay(t *testing.T) {
	s := NewServer(Config{})
	for _, tc := range []struct {
		method, path, body string
		handle             http.HandlerFunc
	}{
		{"GET", "config", "", s.handleShareConfig},
		{"PUT", "config", `{"path":"/tmp/shared"}`, s.handleShareConfig},
		{"POST", "serve", `{"action":"start","vip":"10.244.0.10"}`, s.handleShareServe},
		{"POST", "serve", `{"action":"stop"}`, s.handleShareServe},
		{"POST", "mount", `{"vip":"10.244.0.10"}`, s.handleShareMount},
	} {
		running := !strings.Contains(tc.body, "stop")
		dto := map[string]any{"path": "/tmp/shared", "running": running, "enabled": running, "allow_friends": true, "share_name": "MyNetShare", "username": "alice"}
		if tc.path == "mount" {
			dto = map[string]any{"mounted": true}
		}
		payload, err := json.Marshal(dto)
		if err != nil {
			t.Fatal(err)
		}
		s.Ops = func([]string) (any, error) { return map[string]any{"stdout": string(payload)}, nil }
		rec := httptest.NewRecorder()
		tc.handle(rec, httptest.NewRequest(tc.method, "/api/v1/share/"+tc.path, strings.NewReader(tc.body)))
		var response struct {
			Success bool
			Data    map[string]any
		}
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &response) != nil || !response.Success {
			t.Fatalf("%s: %s", tc.path, rec.Body.String())
		}
		for k, v := range dto {
			if response.Data[k] != v {
				t.Fatalf("%s: missing legacy field %s", tc.path, k)
			}
		}
	}
}

func TestSharePolicyAndMountPath(t *testing.T) {
	s := NewServer(Config{})
	calls := 0
	s.Ops = func(args []string) (any, error) {
		calls++
		if strings.Join(args, " ") != "share config --writable false --allowed-ips 10.0.0.2" {
			t.Fatal(args)
		}
		return map[string]any{"path": "/Documents/MyNet/Share", "running": false, "allowed_ips": []string{"10.0.0.2"}, "writable": false}, nil
	}
	for _, ip := range []string{"10.0.0.2/24", "10.0.0.2"} {
		rec := httptest.NewRecorder()
		s.handleShareConfig(rec, httptest.NewRequest("PUT", "/api/v1/share/config", strings.NewReader(`{"writable":false,"allowed_ips":["`+ip+`"]}`)))
		if strings.Contains(ip, "/") {
			if rec.Code != 400 {
				t.Fatal(rec.Code)
			}
		} else if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"writable":false`) {
			t.Fatal(rec.Body)
		}
	}
	if calls != 1 {
		t.Fatal(calls)
	}
	path := "/Documents/MyNet/10.0.0.2/MyNetShare"
	dto, err := validateShareDTO("mount", map[string]any{"mounted": true, "path": path, "backend": "macos_netfs"})
	if err != nil || dto["path"] != path || dto["backend"] != "macos_netfs" {
		t.Fatal(dto, err)
	}
}

func TestShareMountsUnmountAndPlaceholderStrip(t *testing.T) {
	s := NewServer(Config{})

	// 1. Placeholder username "mynetshare" with empty password is stripped before calling Ops
	var gotMountArgv []string
	s.Ops = func(argv []string) (any, error) {
		gotMountArgv = argv
		return map[string]any{
			"stdout": `{"mounted":true,"path":"/Users/alice/Documents/MyNet/10.244.0.8/MyNetShare","vip":"10.244.0.8","share_name":"MyNetShare","backend":"macos_netfs"}`,
		}, nil
	}
	rec := httptest.NewRecorder()
	s.handleShareMount(rec, httptest.NewRequest(http.MethodPost, "/api/v1/share/mount", strings.NewReader(`{"vip":"10.244.0.8","share_name":"MyNetShare","username":"mynetshare"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	for _, a := range gotMountArgv {
		if a == "--user" || a == "mynetshare" {
			t.Fatalf("placeholder username not stripped: %v", gotMountArgv)
		}
	}

	// 2. GET /api/v1/share/mounts
	s.Ops = func(argv []string) (any, error) {
		if strings.Join(argv, " ") != "share mounts" {
			t.Fatalf("unexpected argv: %v", argv)
		}
		return map[string]any{
			"stdout": `{"items":[{"vip":"10.244.0.8","share_name":"MyNetShare","path":"/Users/alice/Documents/MyNet/10.244.0.8/MyNetShare","url":"smb://10.244.0.8/MyNetShare","backend":"macos_netfs","mounted":true}]}`,
		}, nil
	}
	rec = httptest.NewRecorder()
	s.handleShareMounts(rec, httptest.NewRequest(http.MethodGet, "/api/v1/share/mounts", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"macos_netfs"`) {
		t.Fatalf("mounts failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. POST /api/v1/share/unmount
	s.Ops = func(argv []string) (any, error) {
		if strings.Join(argv, " ") != "share unmount --vip 10.244.0.8 --share MyNetShare" {
			t.Fatalf("unexpected unmount argv: %v", argv)
		}
		return map[string]any{
			"stdout": `{"unmounted":true,"cleaned":true,"vip":"10.244.0.8","share_name":"MyNetShare"}`,
		}, nil
	}
	rec = httptest.NewRecorder()
	s.handleShareUnmount(rec, httptest.NewRequest(http.MethodPost, "/api/v1/share/unmount", strings.NewReader(`{"vip":"10.244.0.8","share_name":"MyNetShare"}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"unmounted":true`) {
		t.Fatalf("unmount failed: %d %s", rec.Code, rec.Body.String())
	}
}
