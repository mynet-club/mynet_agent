package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/utc/endpoint"
	"github.com/mynet-club/mynet_agent/mynet/utc/enrollment"
	"github.com/mynet-club/mynet_agent/mynet/utc/provision"
	"github.com/mynet-club/mynet_agent/mynetd/localapi"
)

// This is a cross-boundary fixture for authenticated local action dispatch,
// provisioning Execute, Laravel-shaped cloud responses, and a real temporary
// utcManager. The GUI's Axios call is separately exercised against the same
// /utc/actions wire contract by its focused unit fixture.
func TestP66AuthenticatedRevokeThroughLocalAPIAndManager(t *testing.T) {
	mgr, _ := setupUTCActionFixture(t, []endpoint.PeerSummary{{Name: "peer_102", TransportID: 102}})
	home := os.Getenv("MYNET_HOME")
	mgr.statePath = filepath.Join(home, "state", "utc", "enabled.json")
	// Start from a persisted enabled intent while deliberately keeping the
	// process stopped. This lets the action prove the enabled→disabled change
	// without starting any utcd process.
	mgr.mu.Lock()
	mgr.enabled = true
	mgr.mu.Unlock()
	if err := mgr.saveIntent(true); err != nil {
		t.Fatal(err)
	}
	if !mgr.Status().Enabled || mgr.Status().Running {
		t.Fatalf("fixture baseline must be enabled with no process: %+v", mgr.Status())
	}
	credDir := filepath.Join(home, "conf")
	if err := os.MkdirAll(credDir, 0o700); err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	cred := map[string]string{
		"user_id": "p66-test-user", "tenant_id": "p66-test-tenant",
		"token": hex.EncodeToString(secret), "auth_token_expires_at": "2099-01-01T00:00:00Z",
		"refresh_token_expires_at": "2099-01-02T00:00:00Z",
	}
	rawCred, _ := json.Marshal(cred)
	if err := os.WriteFile(filepath.Join(credDir, "credential.json"), rawCred, 0o600); err != nil {
		t.Fatal(err)
	}

	var calls []string
	approvalReads := 0
	var actionErr error
	srv := localapi.NewServer(localapi.Config{})
	srv.Relay = func(_ context.Context, method, path string, body []byte) ([]byte, int, error) {
		calls = append(calls, method+" "+path)
		if path == "/api/v1/utc/pair-requests" && method == http.MethodGet {
			approvalReads++
			if approvalReads > 1 {
				return []byte(`{"success":true,"data":{"items":[]}}`), 200, nil
			}
			return []byte(`{"success":true,"data":{"items":[{"id":77,"pair_id":9001,"transport_id":"101","state":"approved","revision":2},{"id":78,"pair_id":9001,"transport_id":"102","state":"approved","revision":2}]}}`), 200, nil
		}
		if path == "/api/v1/utc/pair-requests/77/revoke" && method == http.MethodPost {
			return []byte(`{"success":true,"data":{"item":{"id":77,"pair_id":9001,"transport_id":"101","state":"revoked","revision":3}}}`), 200, nil
		}
		if path == "/api/v1/utc/client-config?node_id=101" && method == http.MethodGet {
			return []byte(`{"success":true,"data":{"node_id":"101","transport_id":"101","edge_candidates":["edge.example:4433"],"edge_candidate_pins":[],"peers":[]}}`), 200, nil
		}
		return nil, 404, fmt.Errorf("unexpected isolated cloud fixture route %s %s", method, path)
	}
	srv.UTCAction = func(ctx context.Context, action provision.Action) (provision.Outcome, error) {
		client, err := srv.UTCActionClient(ctx, action.Node, "p66-test-tenant", func() bool { return true })
		if err != nil {
			return provision.Outcome{}, err
		}
		host := utcActionHost{m: mgr, node: action.Node, current: client.Current}
		out, err := client.Execute(action, host)
		actionErr = err
		return out, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.ServeListener(ln); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	base := "http://" + ln.Addr().String()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar}
	bootstrap, err := http.NewRequest(http.MethodGet, base+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	bootstrap.Header.Set("Origin", base)
	bootResp, err := client.Do(bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	bootResp.Body.Close()
	if len(jar.Cookies(mustParseURL(t, base))) == 0 {
		t.Fatal("bootstrap GET did not issue the local session cookie")
	}
	noCookieReq, err := http.NewRequest(http.MethodPost, base+"/api/v1/utc/actions", strings.NewReader(`{"node_id":"101","operation":"revoke","peer_id":"102"}`))
	if err != nil {
		t.Fatal(err)
	}
	noCookieReq.Header.Set("Origin", base)
	noCookieReq.Header.Set("Content-Type", "application/json")
	noCookie, err := (&http.Client{}).Do(noCookieReq)
	if err != nil {
		t.Fatal(err)
	}
	noCookie.Body.Close()
	if noCookie.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing-cookie action status=%d, want 401", noCookie.StatusCode)
	}
	req, err := http.NewRequest(http.MethodPost, base+"/api/v1/utc/actions", strings.NewReader(`{"node_id":"101","operation":"revoke","peer_id":"102"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", base)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	rawResponse, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Success bool              `json:"success"`
		Data    provision.Outcome `json:"data"`
		Reason  string            `json:"reason_code"`
		Message string            `json:"message"`
	}
	if err := json.Unmarshal(rawResponse, &got); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || !got.Success || got.Data.Cloud != "revoked" || !got.Data.Applied {
		t.Fatalf("local action did not complete: status=%d response=%+v body=%s execute_err=%v", resp.StatusCode, got, rawResponse, actionErr)
	}
	want := []string{"GET /api/v1/utc/pair-requests", "POST /api/v1/utc/pair-requests/77/revoke", "GET /api/v1/utc/client-config?node_id=101", "GET /api/v1/utc/pair-requests"}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("unexpected cloud calls: got %v want %v", calls, want)
	}
	status := mgr.Status()
	if status.Enabled || status.Running {
		t.Fatalf("empty approved topology did not disable manager: %+v", status)
	}
	persisted, ok := mgr.loadIntent()
	if !ok || persisted {
		t.Fatalf("disabled manager state was not persisted: ok=%v enabled=%v", ok, persisted)
	}
	t.Log("revoke: enabled=true -> false, persisted=false, running=false")
	restarted := &utcManager{parent: context.Background(), statePath: mgr.statePath}
	restarted.StartIfEnabled()
	if restarted.Status().Enabled || restarted.Status().Running {
		t.Fatalf("manager restart did not restore disabled state: %+v", restarted.Status())
	}
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// TestP66GUIAxiosToServeListenerLaravelBridge is an opt-in cross-runtime
// fixture. The real GUI service invokes Axios' Node HTTP adapter against a
// real localapi listener. localapi invokes the existing isolated Laravel
// PHPUnit bridge for enrollment, then serves the resulting topology.
func TestP66GUIAxiosToServeListenerLaravelBridge(t *testing.T) {
	if os.Getenv("MYNET_P66_API") == "" {
		t.Skip("opt in with scripts/test_p66_utc_actions.sh")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	// Keep the private home short enough for the runtime state's Unix socket
	// path validation on macOS and Linux.
	home, err := os.MkdirTemp("/tmp", "p66g-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.RemoveAll(home); err != nil {
			t.Error("failed to remove isolated home")
		}
	}()
	t.Setenv("MYNET_HOME", home)
	t.Setenv("MYNET_UTC_CONFIG", "")
	t.Setenv("MYNET_UTC_REFS", "")
	manager := newUTCManager(ctx)
	manager.statePath = filepath.Join(home, "state", "utc", "enabled.json")
	if manager.Status().RefsReady || manager.Status().Enabled || manager.Status().Running {
		t.Fatalf("new temporary manager has unexpected initial state: %+v", manager.Status())
	}

	apiRoot := os.Getenv("MYNET_P66_API")
	guiRoot := os.Getenv("MYNET_P66_GUI")
	utcRoot := os.Getenv("MYNET_P66_UTC")
	phpunit := filepath.Join(apiRoot, "vendor", "bin", "phpunit")
	vitest := filepath.Join(guiRoot, "node_modules", ".bin", "vitest")
	utcdBinary := os.Getenv("MYNET_UTCD_CHECK_BINARY")
	if utcdBinary == "" {
		utcdBinary = filepath.Join(utcRoot, "bin", "macos", "utcd")
	}
	for _, dep := range []string{phpunit, vitest, utcdBinary} {
		if _, err := os.Stat(dep); err != nil {
			t.Fatalf("required isolated bridge dependency missing: %s", dep)
		}
	}

	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	credDir := filepath.Join(home, "conf")
	if err := os.MkdirAll(credDir, 0o700); err != nil {
		t.Fatal(err)
	}
	credential := map[string]string{
		"user_id": "p66-test-user", "tenant_id": "p66-test-tenant",
		"token": hex.EncodeToString(secret), "auth_token_expires_at": "2099-01-01T00:00:00Z",
		"refresh_token_expires_at": "2099-01-02T00:00:00Z",
	}
	rawCredential, err := json.Marshal(credential)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(credDir, "credential.json"), rawCredential, 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var relayCalls, actions []string
	var syncConfig *p66BridgeSync
	phpBridgeSucceeded, installAttempted, bundleInstalled := false, false, false
	installFailure := ""
	applyAttempted, applySucceeded, actionHadError := false, false, false
	srv := localapi.NewServer(localapi.Config{})
	srv.Relay = func(callCtx context.Context, method, path string, body []byte) ([]byte, int, error) {
		mu.Lock()
		relayCalls = append(relayCalls, method+" "+path)
		mu.Unlock()
		if method == http.MethodPost && path == "/api/v1/utc/client-enroll" {
			var request struct {
				CSR  string `json:"csr_pem"`
				Node string `json:"node_id"`
			}
			if err := json.Unmarshal(body, &request); err != nil || request.Node != "3764021915150630" || request.CSR == "" {
				return nil, 400, errors.New("isolated enrollment request invalid")
			}
			payload, err := runP66LaravelBridge(callCtx, apiRoot, home, phpunit, request.CSR)
			if err != nil {
				return nil, 500, errors.New("isolated Laravel enrollment bridge failed")
			}
			if payload.Bundle.Node != request.Node || payload.Bundle.Transport != request.Node {
				return nil, 502, errors.New("Laravel enrollment identity mismatch")
			}
			if payload.Sync.Node != request.Node || payload.Sync.Transport != request.Node {
				return nil, 502, errors.New("Laravel sync identity mismatch")
			}
			mu.Lock()
			phpBridgeSucceeded = true
			syncConfig = &payload.Sync
			mu.Unlock()
			encoded, err := json.Marshal(struct {
				Success bool            `json:"success"`
				Data    p66BridgeBundle `json:"data"`
			}{true, payload.Bundle})
			return encoded, 200, err
		}
		if method == http.MethodGet && path == "/api/v1/utc/client-config?node_id=3764021915150630" {
			mu.Lock()
			cfg := syncConfig
			mu.Unlock()
			if cfg == nil {
				return nil, 503, errors.New("Laravel fixture has not enrolled this node")
			}
			encoded, err := json.Marshal(struct {
				Success bool          `json:"success"`
				Data    p66BridgeSync `json:"data"`
			}{true, *cfg})
			return encoded, 200, err
		}
		return nil, 404, errors.New("unexpected isolated Laravel fixture request")
	}
	srv.UTCAction = func(actionCtx context.Context, action provision.Action) (provision.Outcome, error) {
		mu.Lock()
		actions = append(actions, action.Operation)
		mu.Unlock()
		client, err := srv.UTCActionClient(actionCtx, action.Node, "p66-test-tenant", func() bool { return true })
		if err != nil {
			return provision.Outcome{}, err
		}
		out, executeErr := client.Execute(action, p66TracingHost{
			utcActionHost: utcActionHost{m: manager, node: action.Node, current: client.Current},
			installing:    func() { mu.Lock(); installAttempted = true; mu.Unlock() },
			installed:     func() { mu.Lock(); bundleInstalled = true; mu.Unlock() },
			installFailed: func(class string) { mu.Lock(); installFailure = class; mu.Unlock() },
			applying:      func() { mu.Lock(); applyAttempted = true; mu.Unlock() },
			applied:       func() { mu.Lock(); applySucceeded = true; mu.Unlock() },
		})
		mu.Lock()
		actionHadError = executeErr != nil
		mu.Unlock()
		return out, executeErr
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.ServeListener(ln); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	baseURL := "http://" + ln.Addr().String()

	vitestCtx, vitestCancel := context.WithTimeout(ctx, 130*time.Second)
	defer vitestCancel()
	vitestCmd := exec.CommandContext(vitestCtx, vitest, "run", "src/services/local/__tests__/p66UtcBridge.integration.test.ts", "--environment", "node")
	vitestCmd.Dir = guiRoot
	vitestCmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "MYNET_P66_BRIDGE_URL=" + baseURL, "NODE_ENV=test"}
	vitestCmd.Stdout = io.Discard
	vitestCmd.Stderr = io.Discard
	if err := vitestCmd.Run(); err != nil {
		mu.Lock()
		trace := append([]string(nil), relayCalls...)
		phpOK, attempted, installed, failure := phpBridgeSucceeded, installAttempted, bundleInstalled, installFailure
		applyTried, applied, actionFailed := applyAttempted, applySucceeded, actionHadError
		mu.Unlock()
		t.Fatalf("real GUI Axios bridge failed, exit=%v, relay_routes=%v, php_bridge_succeeded=%t, install_attempted=%t, bundle_installed=%t, install_failure_class=%q, apply_attempted=%t, apply_succeeded=%t, action_had_error=%t, refs_ready=%t", err, trace, phpOK, attempted, installed, failure, applyTried, applied, actionFailed, manager.Status().RefsReady)
	}

	mu.Lock()
	gotActions := append([]string(nil), actions...)
	gotCalls := append([]string(nil), relayCalls...)
	mu.Unlock()
	if !reflect.DeepEqual(gotActions, []string{"enroll", "enroll", "sync"}) {
		t.Fatalf("GUI action order mismatch: %v", gotActions)
	}
	if !reflect.DeepEqual(gotCalls, []string{"POST /api/v1/utc/client-enroll", "GET /api/v1/utc/client-config?node_id=3764021915150630"}) {
		t.Fatalf("Laravel relay order mismatch: %v", gotCalls)
	}
	status := manager.Status()
	if !status.RefsReady || !status.Configured || status.Enabled || status.Running || len(status.Peers) != 1 || status.Peers[0].TransportID != 102 {
		t.Fatalf("GUI enrollment and sync did not produce expected stopped manager projection: %+v", status)
	}
	t.Log("GUI enroll + sync: refs_ready=true configured=true peers=1 enabled=false running=false")
	checkCtx, checkCancel := context.WithTimeout(ctx, 30*time.Second)
	defer checkCancel()
	check := exec.CommandContext(checkCtx, utcdBinary, "--check", "--config", utcConfigPath())
	check.Stdout, check.Stderr = io.Discard, io.Discard
	if err := check.Run(); err != nil {
		t.Fatalf("utcd config validation failed, exit=%v", err)
	}
	t.Log("utcd --check --config <temporary projection> exit=0")
}

type p66TracingHost struct {
	utcActionHost
	installing    func()
	installed     func()
	installFailed func(string)
	applying      func()
	applied       func()
}

func (h p66TracingHost) Apply(cfg provision.Topology) error {
	if h.applying != nil {
		h.applying()
	}
	if err := h.utcActionHost.Apply(cfg); err != nil {
		return err
	}
	if h.applied != nil {
		h.applied()
	}
	return nil
}

func (h p66TracingHost) Install(req enrollment.UTCEnrollInstallRequest) error {
	if h.installing != nil {
		h.installing()
	}
	if err := h.utcActionHost.Install(req); err != nil {
		if h.installFailed != nil {
			h.installFailed(classifyP66InstallError(err))
		}
		return err
	}
	if h.installed != nil {
		h.installed()
	}
	return nil
}

func classifyP66InstallError(err error) string {
	message := err.Error()
	switch {
	case strings.Contains(message, "client.key"):
		return "private_key_missing_or_unreadable"
	case strings.Contains(message, "已有 UTC 身份文件无效"):
		return "private_key_invalid"
	case strings.Contains(message, "解析客户端证书"):
		return "client_certificate_parse_failed"
	case strings.Contains(message, "certificate_pem"):
		return "client_certificate_missing_or_invalid"
	case strings.Contains(message, "客户端证书与本机"):
		return "client_certificate_key_mismatch"
	case strings.Contains(message, "ca_pem"):
		return "ca_certificate_missing_or_invalid"
	case strings.Contains(message, "解析 CA 证书"):
		return "ca_certificate_parse_failed"
	case strings.Contains(message, "trust.core_public_key"):
		return "core_public_key_missing_or_invalid"
	case strings.Contains(message, "material.server_pin"):
		return "server_pin_missing_or_invalid"
	case strings.Contains(message, "material.edge_pin"):
		return "edge_pin_missing_or_invalid"
	case strings.Contains(message, "material.core_ticket_public"):
		return "ticket_public_key_missing_or_invalid"
	case strings.Contains(message, "material.relay_pin"):
		return "relay_pin_missing_or_invalid"
	case strings.Contains(message, "material.relay_public"):
		return "relay_public_key_missing_or_invalid"
	case strings.Contains(message, "material.url"):
		return "material_url_invalid"
	case strings.Contains(message, "issuer") || strings.Contains(message, "key_id"):
		return "material_issuer_or_key_id_missing"
	case strings.Contains(message, "创建 UTC 状态目录"):
		return "state_directory_create_failed"
	case strings.Contains(message, "写入客户端证书"):
		return "client_certificate_write_failed"
	case strings.Contains(message, "写入 CA 证书"):
		return "ca_certificate_write_failed"
	case strings.Contains(message, "写入 identity.ref"):
		return "identity_reference_write_failed"
	case strings.Contains(message, "写入 trust.ref"):
		return "trust_reference_write_failed"
	case strings.Contains(message, "写入 material.ref"):
		return "material_reference_write_failed"
	case strings.Contains(message, "写入 utcd.refs"):
		return "refs_candidate_write_failed"
	case strings.Contains(message, "校验 utcd.refs"):
		return "refs_candidate_validation_failed"
	case strings.Contains(message, "发布 utcd.refs"):
		return "refs_publish_failed"
	default:
		return "filesystem_or_unclassified_install_failure"
	}
}

type p66LaravelBridgePayload struct {
	Bundle p66BridgeBundle `json:"bundle"`
	Sync   p66BridgeSync   `json:"sync"`
}

type p66BridgeBundle struct {
	enrollment.UTCEnrollInstallRequest
	Transport string `json:"transport_id"`
	Node      string `json:"node_id"`
}

type p66BridgeSync struct {
	localapi.UTCSyncRequest
	Node      string `json:"node_id"`
	Transport string `json:"transport_id"`
}

func runP66LaravelBridge(ctx context.Context, apiRoot, privateHome, phpunit, csr string) (p66LaravelBridgePayload, error) {
	var payload p66LaravelBridgePayload
	response, err := os.CreateTemp(privateHome, "laravel-response-")
	if err != nil {
		return payload, err
	}
	defer func() { _ = response.Close(); _ = os.Remove(response.Name()) }()
	cmdCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, phpunit, "--filter", "test_agent_csr_and_config_bridge", "app/Modules/Utc/tests/Feature/UtcClientEnrollApiTest.php")
	cmd.Dir = apiRoot
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + privateHome, "TMPDIR=" + privateHome,
		"APP_ENV=testing", "APP_CONFIG_CACHE=" + filepath.Join(privateHome, "config.php"),
		"DB_CONNECTION=sqlite", "DB_DATABASE=:memory:", "DB_URL=", "UTC_AGENT_BRIDGE=1",
	}
	cmd.Stdin = strings.NewReader(csr)
	cmd.ExtraFiles = []*os.File{response}
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Run(); err != nil {
		return payload, err
	}
	if _, err := response.Seek(0, 0); err != nil {
		return payload, err
	}
	if err := json.NewDecoder(response).Decode(&payload); err != nil {
		return payload, err
	}
	return payload, nil
}
