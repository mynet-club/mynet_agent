package main

import (
	"bufio"
	"bytes"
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
	"regexp"
	"strings"
	"sync"
	"syscall"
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

// TestP66GUIAxiosPairsThroughSingleLaravelProcess keeps all pair actions in a
// single Laravel PHPUnit process and therefore a single SQLite :memory: DB.
func TestP66GUIAxiosPairsThroughSingleLaravelProcess(t *testing.T) {
	if os.Getenv("MYNET_P66_API") == "" || os.Getenv("MYNET_P66_GUI") == "" || os.Getenv("MYNET_P66_UTC") == "" {
		t.Skip("opt in with scripts/test_p66_utc_pair_chain.sh")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 210*time.Second)
	defer cancel()
	phpHome, err := os.MkdirTemp("/tmp", "p66pair-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.RemoveAll(phpHome); err != nil {
			t.Error("isolated Laravel home cleanup failed")
			return
		}
		if _, err := os.Stat(phpHome); !os.IsNotExist(err) {
			t.Error("isolated Laravel home remains after cleanup")
		}
		t.Log("isolated Laravel home cleanup=removed")
	}()
	apiRoot, guiRoot := os.Getenv("MYNET_P66_API"), os.Getenv("MYNET_P66_GUI")
	phpunit := filepath.Join(apiRoot, "vendor", "bin", "phpunit")
	vitest := filepath.Join(guiRoot, "node_modules", ".bin", "vitest")
	utcdBinary := os.Getenv("MYNET_UTCD_CHECK_BINARY")
	if utcdBinary == "" {
		utcdBinary = filepath.Join(os.Getenv("MYNET_P66_UTC"), "bin", "macos", "utcd")
	}
	for _, dep := range []string{phpunit, vitest, utcdBinary} {
		if _, err := os.Stat(dep); err != nil {
			t.Fatalf("required isolated pair bridge dependency missing: %s", dep)
		}
	}
	edgeListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("cannot allocate isolated loopback material endpoint")
	}
	edgeAddress := edgeListener.Addr().String()
	defer edgeListener.Close()
	bridge, err := startP66PairLaravel(ctx, apiRoot, phpHome, phpunit, edgeAddress)
	if err != nil {
		t.Fatalf("start isolated Laravel pair bridge failed: %v", err)
	}
	defer bridge.Close()

	manager := setupP66PairActionManager(t, ctx, bridge.identity.TenantID, bridge.identity.UserID)
	runtimeDir := os.Getenv("MYNET_P66_RUNTIME")
	if runtimeDir != "" {
		defer manager.SetEnabled(false)
		dir := filepath.Join(os.Getenv("MYNET_HOME"), "conf", "probe", "udp")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "node.conf"), []byte("listen "+os.Getenv("MYNET_P66_PORT")+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(runtimeDir, "ready"), nil, 0600); err != nil {
			t.Fatal(err)
		}
		if !p66Gate(ctx, runtimeDir, "registered", 60*time.Second) {
			t.Fatal("Core registration timeout")
		}
	}
	var mu sync.Mutex
	var calls []string
	var executorProbe *p66ExecutorProbe
	var executorProbeFailed bool
	var managerChildPID int
	type pairObservation struct {
		operation string
		peer      string
		cloud     string
		applied   bool
		peers     []localapi.UTCPeerState
	}
	var observations []pairObservation
	var checkedStates []string
	var checkFailures []string
	srv := localapi.NewServer(localapi.Config{})
	srv.UTCSetEnabled = func(enabled bool) (localapi.UTCLocalStatus, error) {
		before := manager.Status()
		_, err := manager.SetEnabled(enabled)
		status := manager.Status()
		if err == nil && !enabled {
			mu.Lock()
			probe := executorProbe
			mu.Unlock()
			if probe != nil {
				manager.mu.Lock()
				remainingPID := manager.childPID
				manager.mu.Unlock()
				probe.Canceled = true
				probe.ManagerStopped = !status.Running && remainingPID == 0
				probe.Waited = probe.ManagerStopped
				if managerChildPID != 0 {
					if process, findErr := os.FindProcess(managerChildPID); findErr == nil {
						probe.ProcessExited = process.Signal(syscall.Signal(0)) != nil
					}
				}
				_ = edgeListener.Close()
				probe.ListenerReleased = p66ListenerReleased(edgeListener.Addr().String())
				if before.Running && managerChildPID != 0 {
					manager.mu.Lock()
					probe.RepeatSamePID = probe.RepeatSamePID && manager.childPID == 0
					manager.mu.Unlock()
				}
			}
		}
		return status, err
	}
	srv.Relay = func(_ context.Context, method, path string, body []byte) ([]byte, int, error) {
		mu.Lock()
		calls = append(calls, method+" "+path)
		mu.Unlock()
		result, err := bridge.Request(method, path, body)
		if err != nil {
			return nil, 502, errors.New("isolated Laravel pair bridge request failed")
		}
		// Hold the successful revoke response until Relay denial is measured
		// with the same live manager, before local empty projection can stop it.
		if runtimeDir != "" && result.Status == 200 && strings.HasSuffix(path, "/revoke") {
			if !p66Gate(ctx, runtimeDir, "denied", 19*time.Second) {
				return nil, 504, errors.New("missing Relay denial")
			}
		}
		raw, err := json.Marshal(result.JSON)
		if err != nil {
			return nil, 502, err
		}
		return raw, result.Status, nil
	}
	srv.UTCAction = func(actionCtx context.Context, action provision.Action) (provision.Outcome, error) {
		client, err := srv.UTCActionClient(actionCtx, action.Node, bridge.identity.TenantID, func() bool { return true })
		if err != nil {
			return provision.Outcome{}, err
		}
		out, executeErr := client.Execute(action, utcActionHost{m: manager, node: action.Node, current: client.Current})
		if executeErr == nil {
			mu.Lock()
			if action.Operation != "enable" {
				observations = append(observations, pairObservation{action.Operation, action.Peer, out.Cloud, out.Applied, append([]localapi.UTCPeerState(nil), manager.Status().Peers...)})
			}
			if action.Operation != "enable" && out.Applied && len(manager.Status().Peers) > 0 {
				checkCtx, cancel := context.WithTimeout(actionCtx, 20*time.Second)
				check := exec.CommandContext(checkCtx, utcdBinary, "--check", "--config", utcConfigPath())
				check.Stdout, check.Stderr = io.Discard, io.Discard
				if checkErr := check.Run(); checkErr != nil {
					checkFailures = append(checkFailures, "non-empty projection utcd --check failed")
				} else {
					checkedStates = append(checkedStates, action.Operation+":"+action.Peer)
				}
				cancel()
			}
			mu.Unlock()
		}
		if executeErr == nil && action.Operation == "enable" {
			mu.Lock()
			previous := executorProbe
			if runtimeDir != "" {
				mu.Unlock()
				peers := manager.Status().Peers
				if len(peers) != 1 {
					return out, errors.New("missing projected peer")
				}
				return out, os.WriteFile(filepath.Join(runtimeDir, "bind"), []byte(peers[0].UDPBind), 0600)
			}
			mu.Unlock()
			probe, probeErr := runP66ExecutorProbe(actionCtx, utcdBinary, utcConfigPath(), manager, edgeListener, previous)
			mu.Lock()
			executorProbe = &probe
			if probe.ProcessReady {
				managerChildPID = probe.PID
			}
			if probeErr != nil {
				executorProbeFailed = true
			}
			mu.Unlock()
		}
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
	vitestCtx, vitestCancel := context.WithTimeout(ctx, 170*time.Second)
	defer vitestCancel()
	vitestArgs := []string{"run", "src/services/local/__tests__/p66UtcPairChain.integration.test.ts", "--environment", "node", "--reporter=verbose"}
	cmd := exec.CommandContext(vitestCtx, vitest, vitestArgs...)
	cmd.Dir = guiRoot
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "MYNET_P66_BRIDGE_URL=" + baseURL, "NODE_ENV=test"}
	if runtimeDir != "" {
		cmd.Env = append(cmd.Env, "MYNET_P66_RUNTIME="+runtimeDir)
		vitestArgs = append(vitestArgs, "-t", "holds a self-service pair")
		cmd.Args = append([]string{vitest}, vitestArgs...)
	}
	var vitestOutput bytes.Buffer
	cmd.Stdout, cmd.Stderr = &vitestOutput, &vitestOutput
	vitestStarted := time.Now()
	if err := cmd.Run(); err != nil {
		_ = bridge.Finish()
		t.Logf("P66 Laravel bridge sanitized summary: %s", safeP66BridgeDiagnostics(bridge.output.String()))
		reason := "unknown"
		if match := regexpP66LocalReason.FindStringSubmatch(vitestOutput.String()); len(match) == 2 {
			reason = match[1]
		}
		mu.Lock()
		routeTrace := append([]string(nil), calls...)
		mu.Unlock()
		t.Logf("P66 GUI action failure detail: %s", p66LocalActionFailure(vitestOutput.String()))
		t.Fatalf("GUI pair action bridge failed: child_status=nonzero local_reason=%s routes=%v manager_enabled=%t running=%t peers=%d", reason, routeTrace, manager.Status().Enabled, manager.Status().Running, len(manager.Status().Peers))
	}
	t.Logf("nested Vitest command=vitest %s elapsed_ms=%d exit=0", strings.Join(vitestArgs, " "), time.Since(vitestStarted).Milliseconds())
	if err := bridge.Finish(); err != nil {
		t.Fatal("Laravel PHPUnit bridge failed after JSONL sequence")
	}
	t.Logf("nested PHPUnit command=phpunit --filter test_agent_pair_jsonl_bridge_keeps_one_database_and_session P66PairActionBridgeTest.php elapsed_ms=%d exit=0", time.Since(bridge.started).Milliseconds())
	t.Log("nested Vitest summary: " + p66SafeTestSummary(vitestOutput.String()))
	phpSummary := bridge.Summary()
	if !strings.HasPrefix(phpSummary, "OK (1 test") {
		t.Fatalf("nested PHPUnit named test summary missing or failed: %s", phpSummary)
	}
	t.Log("nested Laravel PHPUnit summary: " + phpSummary)
	if runtimeDir != "" {
		revoked := regexp.MustCompile(`P66_DYNAMIC_REVOKED [1-9][0-9]+`).FindString(bridge.output.String())
		st := manager.Status()
		if revoked == "" || len(checkedStates) != 1 || len(checkFailures) != 0 || st.Enabled || st.Running || len(st.Peers) != 0 {
			t.Fatal("dynamic revoke or projection incomplete")
		}
		t.Log(revoked, "projection checked and manager stopped")
		return
	}
	quotaSummary := regexp.MustCompile(`P66_DB_SUMMARY ensure_calls=(\d+) policy_count=(\d+) default_mbps=(\d+) default_bytes=(\d+) explicit_mbps=(\d+) explicit_bytes=(\d+)`).FindStringSubmatch(bridge.output.String())
	wantEnsureCalls := "2"
	if strings.Contains(bridge.output.String(), "P66_LIVE_CORE_PAIR_RESPONSE_COUNT 2") {
		wantEnsureCalls = "0"
		t.Log("live Core admin mTLS returned two distinct pair IDs; no frame count inferred from route success")
	}
	wantQuotaSummary := []string{wantEnsureCalls, "2", "100", "1000000000000000", "250", "2000000000000000"}
	if len(quotaSummary) != len(wantQuotaSummary)+1 || !reflect.DeepEqual(quotaSummary[1:], wantQuotaSummary) {
		t.Fatal("Laravel database quota summary missing or inconsistent")
	}
	t.Logf("Laravel DB assertions: ensure_calls=%s policy_count=%s default=%s Mbps/%s bytes explicit=%s Mbps/%s bytes", quotaSummary[1], quotaSummary[2], quotaSummary[3], quotaSummary[4], quotaSummary[5], quotaSummary[6])
	for _, line := range strings.Split(bridge.output.String(), "\n") {
		if strings.HasPrefix(line, "P66_LIVE_CORE_PAIR_RESPONSE_COUNT ") ||
			strings.HasPrefix(line, "P66_LIVE_CORE_DESIRED ") ||
			strings.HasPrefix(line, "P66_DB_SUMMARY ") {
			t.Log(line)
		}
	}
	status := manager.Status()
	_, activeConfigErr := os.Stat(utcConfigPath())
	if status.Enabled || status.Running || len(status.Peers) != 0 || activeConfigErr == nil {
		t.Fatalf("final empty projection must stop and retire active config: enabled=%t running=%t peers=%d", status.Enabled, status.Running, len(status.Peers))
	}
	mu.Lock()
	gotCalls := append([]string(nil), calls...)
	gotObservations := append([]pairObservation(nil), observations...)
	mu.Unlock()
	if len(gotObservations) != 8 {
		t.Fatalf("expected 8 UTC actions with successful HTTP outcomes, got %d", len(gotObservations))
	}
	if gotObservations[5].cloud != "revoked" || len(gotObservations[5].peers) != 1 || gotObservations[5].peers[0].TransportID != 3764021915150632 {
		t.Fatalf("revoking B did not retain C projection: cloud=%s peers=%+v", gotObservations[5].cloud, gotObservations[5].peers)
	}
	if gotObservations[6].cloud != "not_found" || len(gotObservations[6].peers) != 1 || gotObservations[6].peers[0].TransportID != 3764021915150632 {
		t.Fatalf("repeated B revoke was not a harmless not_found: cloud=%s peers=%+v", gotObservations[6].cloud, gotObservations[6].peers)
	}
	if len(gotObservations[3].peers) != 2 || len(gotObservations[5].peers) != 1 || len(gotObservations[6].peers) != 1 || gotObservations[3].peers[1].UDPBind == "" || gotObservations[3].peers[1].UDPBind != gotObservations[5].peers[0].UDPBind || gotObservations[3].peers[1].UDPTarget != gotObservations[5].peers[0].UDPTarget {
		t.Fatalf("revoking B did not preserve C UDP mapping: before=%+v after=%+v", gotObservations[3].peers, gotObservations[5].peers)
	}
	if gotObservations[5].peers[0].UDPBind != gotObservations[6].peers[0].UDPBind || gotObservations[5].peers[0].UDPTarget != gotObservations[6].peers[0].UDPTarget {
		t.Fatal("repeated B revoke changed C UDP mapping")
	}
	if gotObservations[7].cloud != "revoked" || len(gotObservations[7].peers) != 0 {
		t.Fatalf("final C revoke did not produce empty projection: %+v", gotObservations[7])
	}
	for _, required := range []string{
		"POST /api/v1/utc/pair-requests", "GET /api/v1/utc/client-config?node_id=3764021915150630",
	} {
		if !containsP66(gotCalls, required) {
			t.Fatalf("expected route call absent: %s", required)
		}
	}
	mu.Lock()
	checks, failures := append([]string(nil), checkedStates...), append([]string(nil), checkFailures...)
	mu.Unlock()
	if len(failures) != 0 || len(checks) != 6 {
		t.Fatalf("expected utcd --check for each non-empty state; checked=%v failures=%d", checks, len(failures))
	}
	mu.Lock()
	probe, probeFailed := executorProbe, executorProbeFailed
	mu.Unlock()
	if probe == nil {
		t.Fatal("remaining-C utcd execution probe did not return a status")
	}
	if probeFailed || !probe.ConnectionObserved || !probe.ProcessReady || !probe.RepeatSamePID || !probe.Canceled || !probe.ManagerStopped || !probe.Waited || !probe.ProcessExited || !probe.ListenerReleased {
		t.Fatalf("manager-owned remaining-C utcd lifecycle incomplete: connected=%t ready=%t repeat_same_pid=%t canceled=%t stopped=%t waited=%t exited=%t released=%t", probe.ConnectionObserved, probe.ProcessReady, probe.RepeatSamePID, probe.Canceled, probe.ManagerStopped, probe.Waited, probe.ProcessExited, probe.ListenerReleased)
	}
	retired, err := filepath.Glob(filepath.Join(filepath.Dir(utcConfigPath()), ".utc-retired-*", "projection.conf"))
	if err != nil || len(retired) != 1 {
		t.Fatalf("expected exactly one archived final projection, found %d", len(retired))
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(utcConfigPath()), "utcd.refs")); err != nil {
		t.Fatalf("UTC refs should remain after last revoke: %v", err)
	}
	if len(gotObservations[7].peers) != 0 || status.Configured || !status.RefsReady {
		t.Fatal("final revoke must leave no active projection")
	}
	restarted := newUTCManager(ctx)
	restarted.StartIfEnabled()
	if restarted.Status().Enabled || restarted.Status().Running || restarted.Status().Configured || len(restarted.Status().Peers) != 0 {
		t.Fatalf("archived projection became active after manager restart: %+v", restarted.Status())
	}
	t.Logf("non-empty utcd --check states=%v", checks)
	if !probeFailed {
		t.Logf("remaining-C utcd process: connection_observed=%t process_ready=%t repeat_same_pid=%t canceled=%t manager_stopped=%t wait=complete process_exited=true listener_released=true", probe.ConnectionObserved, probe.ProcessReady, probe.RepeatSamePID, probe.Canceled, probe.ManagerStopped)
	}
	for _, observation := range gotObservations {
		t.Logf("action=%s peer=%s cloud=%s applied=%t projected_peers=%d", observation.operation, observation.peer, observation.cloud, observation.applied, len(observation.peers))
	}
	t.Log("single Laravel DB pair sequence completed; final projection archived, refs retained, manager restart stayed disabled")
}

func safeP66BridgeDiagnostics(output string) string {
	var rows []string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "P66 API route ") || strings.HasPrefix(line, "P66_DB_SUMMARY ") {
			rows = append(rows, line)
		}
	}
	if len(rows) > 12 {
		rows = rows[len(rows)-12:]
	}
	return strings.Join(rows, " | ")
}

func containsP66(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

var regexpP66LocalReason = regexp.MustCompile(`local action [a-z]+ peer=[0-9-]+ rejected: ([A-Z_0-9]+)`)

func setupP66PairActionManager(t *testing.T, ctx context.Context, tenantID, userID string) *utcManager {
	t.Helper()
	home, err := os.MkdirTemp("/tmp", "p66pair-agent-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(home); err != nil {
			t.Error("isolated manager home cleanup failed")
			return
		}
		if _, err := os.Stat(home); !os.IsNotExist(err) {
			t.Error("isolated manager home remains after cleanup")
		}
		t.Log("isolated manager home cleanup=removed")
	})
	t.Setenv("MYNET_HOME", home)
	t.Setenv("MYNET_UTC_CONFIG", "")
	confDir := filepath.Join(home, "conf", "utc")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatal(err)
	}
	credentialDir := filepath.Join(home, "conf")
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	credential, err := json.Marshal(map[string]string{
		"user_id": userID, "tenant_id": tenantID, "token": hex.EncodeToString(secret),
		"auth_token_expires_at": "2099-01-01T00:00:00Z", "refresh_token_expires_at": "2099-01-02T00:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(credentialDir, "credential.json"), credential, 0o600); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(home, "state", "utc")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	refs := endpoint.Refs{IdentityRef: filepath.Join(confDir, "identity.ref"), TrustRef: filepath.Join(confDir, "trust.ref"),
		MaterialRef: filepath.Join(confDir, "material.ref"), StateDir: stateDir}
	refsPath := filepath.Join(confDir, "utcd.refs")
	content := "identity_ref=" + refs.IdentityRef + "\ntrust_ref=" + refs.TrustRef + "\nmaterial_ref=" + refs.MaterialRef + "\nstate_dir=" + refs.StateDir + "\n"
	if err := os.WriteFile(refsPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MYNET_UTC_REFS", refsPath)
	manager := newUTCManager(ctx)
	if st := manager.Status(); st.RefsReady || st.Configured || st.Enabled || st.Running || len(st.Peers) != 0 {
		t.Fatalf("pair fixture must start un-enrolled, without topology or running state: %+v", st)
	}
	return manager
}

func p66SafeTestSummary(output string) string {
	var lines []string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "✓") || strings.HasPrefix(line, "Tests ") || strings.HasPrefix(line, "Test Files ") {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return "missing named test summary"
	}
	return strings.Join(lines, " | ")
}

func p66LocalActionFailure(output string) string {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "local action ") && strings.Contains(line, " rejected: ") {
			if len(line) > 240 {
				line = line[:240]
			}
			return line
		}
	}
	return "no local action detail emitted"
}

type p66PairLaravel struct {
	stdin    io.WriteCloser
	fd3      *os.File
	scanner  *bufio.Scanner
	cmd      *exec.Cmd
	done     bool
	output   bytes.Buffer
	cancel   context.CancelFunc
	identity p66PairIdentity
	started  time.Time
}
type p66PairIdentity struct {
	TenantID string `json:"tenant_id"`
	UserID   string `json:"user_id"`
}
type p66PairReply struct {
	Status int             `json:"status"`
	JSON   json.RawMessage `json:"json"`
}

type p66ExecutorProbe struct {
	PID                int
	ConnectionObserved bool
	ProcessReady       bool
	RepeatSamePID      bool
	Canceled           bool
	ManagerStopped     bool
	Waited             bool
	ProcessExited      bool
	ListenerReleased   bool
	ExitCode           int
	Reason             string
}

func runP66ExecutorProbe(parent context.Context, binary, configPath string, manager *utcManager, listener net.Listener, previous *p66ExecutorProbe) (p66ExecutorProbe, error) {
	var result p66ExecutorProbe
	if previous != nil {
		result = *previous
	}
	status := manager.Status()
	if !status.Configured || len(status.Peers) != 1 || status.Peers[0].TransportID != 3764021915150632 {
		return result, errors.New("manager projection is not C-only")
	}
	tcpListener, ok := listener.(*net.TCPListener)
	if !ok {
		return result, errors.New("loopback listener type is invalid")
	}
	_ = tcpListener.SetDeadline(time.Now().Add(7 * time.Second))
	type acceptResult struct {
		conn net.Conn
		err  error
	}
	accepted := make(chan acceptResult, 1)
	go func() {
		conn, err := tcpListener.Accept()
		accepted <- acceptResult{conn: conn, err: err}
	}()
	startCtx, startCancel := context.WithTimeout(parent, 8*time.Second)
	defer startCancel()
	var pid int
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		manager.mu.Lock()
		pid = manager.childPID
		manager.mu.Unlock()
		if pid != 0 && manager.Status().Running {
			break
		}
		select {
		case <-startCtx.Done():
			return result, errors.New("manager child PID did not become observable")
		case <-time.After(20 * time.Millisecond):
		}
	}
	if pid == 0 || !manager.Status().Running {
		return result, errors.New("manager running state has no live child PID")
	}
	result.ProcessReady = true
	if previous != nil && previous.ProcessReady {
		if previous.PID != pid {
			return result, errors.New("repeat GUI enable changed manager child PID")
		}
		result.RepeatSamePID = true
		return result, nil
	}
	result.PID = pid
	manager.mu.Lock()
	repeatedPID := manager.childPID
	manager.mu.Unlock()
	if repeatedPID != pid {
		return result, errors.New("manager status and child PID disagree")
	}
	select {
	case item := <-accepted:
		if item.err == nil {
			result.ConnectionObserved = true
			_ = item.conn.Close()
		}
	case <-startCtx.Done():
		return result, errors.New("manager-owned utcd did not contact loopback endpoint")
	}
	return result, nil
}

func p66ListenerReleased(address string) bool {
	conn, err := net.DialTimeout("tcp", address, 200*time.Millisecond)
	if err != nil {
		return true
	}
	_ = conn.Close()
	return false
}

func p66Gate(ctx context.Context, dir, name string, limit time.Duration) bool {
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

func startP66PairLaravel(ctx context.Context, apiRoot, home, phpunit, loopbackEdge string) (*p66PairLaravel, error) {
	db := ":memory:"
	if dir := os.Getenv("MYNET_P66_RUNTIME"); dir != "" {
		st, err := os.Lstat(dir)
		if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 || filepath.Dir(dir) != "/tmp" || !strings.HasPrefix(filepath.Base(dir), "utc-multi-ctrl-") {
			return nil, errors.New("invalid private UTC runtime")
		}
		db = filepath.Join(dir, "api.sqlite")
		f, err := os.OpenFile(db, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return nil, err
		}
		if err = f.Close(); err != nil {
			return nil, err
		}
	}
	readFD3, writeFD3, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 190*time.Second)
	cmd := exec.CommandContext(cmdCtx, phpunit, "--filter", "test_agent_pair_jsonl_bridge_keeps_one_database_and_session", "app/Modules/Utc/tests/Feature/P66PairActionBridgeTest.php")
	cmd.Dir = apiRoot
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TMPDIR=" + home, "APP_ENV=testing", "APP_CONFIG_CACHE=" + filepath.Join(home, "config.php"), "DB_CONNECTION=sqlite", "DB_DATABASE=" + db, "DB_URL=", "UTC_P66_PAIR_BRIDGE=1", "MYNET_P66_LOOPBACK_EDGE=" + loopbackEdge}
	for _, key := range []string{"MYNET_P66_RUNTIME", "MYNET_P66_EDGE_INVENTORY", "MYNET_P66_CONTROL", "MYNET_P66_CORE_ADMIN_ADDR", "MYNET_P66_CORE_ADMIN_CA",
		"MYNET_P66_CORE_ADMIN_CERT", "MYNET_P66_CORE_ADMIN_KEY",
		"MYNET_P66_CORE_SPKI_3764021915150631", "MYNET_P66_CORE_SPKI_3764021915150632"} {
		if value := os.Getenv(key); value != "" {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	cmd.ExtraFiles = []*os.File{writeFD3}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		_ = readFD3.Close()
		_ = writeFD3.Close()
		cancel()
		return nil, err
	}
	bridge := &p66PairLaravel{fd3: readFD3, cmd: cmd, cancel: cancel}
	cmd.Stdout = &bridge.output
	cmd.Stderr = &bridge.output
	if err := cmd.Start(); err != nil {
		_ = readFD3.Close()
		_ = writeFD3.Close()
		cancel()
		return nil, err
	}
	_ = writeFD3.Close()
	bridge.stdin = stdin
	bridge.scanner = bufio.NewScanner(readFD3)
	bridge.started = time.Now()
	if !bridge.scanner.Scan() {
		cancel()
		_ = bridge.stdin.Close()
		_ = bridge.fd3.Close()
		_ = bridge.cmd.Wait()
		return nil, fmt.Errorf("Laravel identity handshake missing: %s", safeP66BridgeDiagnostics(bridge.output.String()))
	}
	var hello struct {
		Kind string `json:"kind"`
		p66PairIdentity
	}
	if err := json.Unmarshal(bridge.scanner.Bytes(), &hello); err != nil || hello.Kind != "identity" || hello.TenantID == "" || hello.UserID == "" {
		cancel()
		_ = bridge.stdin.Close()
		_ = bridge.fd3.Close()
		_ = bridge.cmd.Wait()
		return nil, errors.New("Laravel identity handshake invalid")
	}
	bridge.identity = hello.p66PairIdentity
	return bridge, nil
}

func (b *p66PairLaravel) Request(method, path string, body []byte) (p66PairReply, error) {
	var reply p66PairReply
	raw, err := json.Marshal(map[string]string{"method": method, "path": path, "body": string(body)})
	if err != nil {
		return reply, err
	}
	if _, err = b.stdin.Write(append(raw, '\n')); err != nil {
		return reply, err
	}
	if !b.scanner.Scan() {
		if err := b.scanner.Err(); err != nil {
			return reply, fmt.Errorf("Laravel JSONL response scan: %w", err)
		}
		return reply, errors.New("Laravel JSONL response missing (EOF)")
	}
	if err := json.Unmarshal(b.scanner.Bytes(), &reply); err != nil {
		return reply, err
	}
	return reply, nil
}

func (b *p66PairLaravel) Finish() error {
	if b.done {
		return nil
	}
	b.done = true
	_ = b.stdin.Close()
	err := b.cmd.Wait()
	b.cancel()
	_ = b.fd3.Close()
	return err
}

func (b *p66PairLaravel) Summary() string {
	for _, line := range strings.Split(b.output.String(), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "OK (") || strings.HasPrefix(line, "FAILURES!") || strings.HasPrefix(line, "Tests: ") {
			return line
		}
	}
	return "missing named PHPUnit summary"
}
func (b *p66PairLaravel) Close() {
	if b.done {
		return
	}
	_ = b.Finish()
	_ = b.fd3.Close()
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
