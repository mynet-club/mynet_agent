package localapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

func postTrustedJSON(t *testing.T, handler http.Handler, path, token string, payload any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var body *bytes.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		body = bytes.NewReader(raw)
	} else {
		body = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8096"+path, body)
	req.Host = "127.0.0.1:8096"
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func decodeJSONMap(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal json: %v body=%s", err, string(raw))
	}
	return m
}

func previewMCPViaHTTP(t *testing.T, s *Server, name string, args map[string]any, headers map[string]string) (map[string]any, bool, *httptest.ResponseRecorder) {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      name,
			"arguments": args,
		},
	})
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8096/mcp", bytes.NewReader(raw))
	req.Host = "127.0.0.1:8096"
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /mcp %s status=%d body=%s", name, rec.Code, rec.Body.String())
	}
	var rpcResp struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			StructuredContent map[string]any `json:"structuredContent"`
			IsError           bool           `json:"isError"`
		} `json:"result"`
		Error *mcpRPCError `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rpcResp); err != nil {
		t.Fatalf("unmarshal rpc resp: %v body=%s", err, rec.Body.String())
	}
	if rpcResp.Error != nil {
		t.Fatalf("unexpected rpc error on %s: %+v", name, rpcResp.Error)
	}
	out := rpcResp.Result.StructuredContent
	if out == nil && len(rpcResp.Result.Content) > 0 {
		_ = json.Unmarshal([]byte(rpcResp.Result.Content[0].Text), &out)
	}
	return out, rpcResp.Result.IsError, rec
}

func newTrustedTestServer() *Server {
	s := NewServer(Config{})
	s.SetAssistantToken("strong-local-token-as04-0123456789")
	return s
}
func confirmAndExecutePreview(t *testing.T, s *Server, preview map[string]any, idemKey string) (map[string]any, int, string) {
	t.Helper()
	opID := anyToString(preview["operation_id"])
	if opID == "" {
		t.Fatalf("preview missing operation_id: %+v", preview)
	}
	actorID := "local-user"
	if v := anyToString(preview["actor_id"]); v != "" {
		actorID = v
	}
	sessionID := "local-session"
	if v := anyToString(preview["session_id"]); v != "" {
		sessionID = v
	}
	targetID := anyToString(preview["target_identity"])
	digest := anyToString(preview["normalized_params_digest"])
	preState := anyToString(preview["pre_state_version"])
	token := s.assistantToken
	if token == "" {
		token = s.RotateAssistantToken()
	}

	confirmRec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/confirm", token, trustedConfirmRequest{
		OperationID:            opID,
		ActorID:                actorID,
		SessionID:              sessionID,
		TargetDeviceID:         targetID,
		NormalizedParamsDigest: digest,
		PreStateVersion:        preState,
		UserEventID:            "evt-" + networkID(),
		UserEventType:          "button_click",
		UserConfirmed:          true,
	}, nil)
	if confirmRec.Code != http.StatusOK {
		return decodeJSONMap(t, confirmRec.Body.Bytes()), confirmRec.Code, anyToString(decodeJSONMap(t, confirmRec.Body.Bytes())["code"])
	}
	confirmBody := decodeJSONMap(t, confirmRec.Body.Bytes())
	nonce := anyToString(confirmBody["confirmation_nonce"])
	if nonce == "" {
		t.Fatalf("confirm response missing confirmation_nonce: %+v", confirmBody)
	}

	execRec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/execute", token, trustedExecuteRequest{
		OperationID:            opID,
		ConfirmationNonce:      nonce,
		ActorID:                actorID,
		SessionID:              sessionID,
		TargetDeviceID:         targetID,
		NormalizedParamsDigest: digest,
		IdempotencyKey:         idemKey,
	}, nil)
	execBody := decodeJSONMap(t, execRec.Body.Bytes())
	return execBody, execRec.Code, anyToString(execBody["code"])
}

func previewAndExecuteTrustedMCP(t *testing.T, s *Server, name string, args map[string]any) (map[string]any, bool) {
	t.Helper()
	preview, isErr, _ := previewMCPViaHTTP(t, s, name, args, nil)
	if isErr {
		return preview, true
	}
	execBody, status, code := confirmAndExecutePreview(t, s, preview, "")
	if status != http.StatusOK || execBody["success"] != true {
		if code != "" {
			execBody["code"] = code
		}
		return execBody, true
	}
	res, _ := execBody["result"].(map[string]any)
	if res == nil {
		if na, ok := execBody["result"].(netArgs); ok {
			res = na
		}
	}
	if res == nil {
		res = execBody
	}
	return res, false
}

func TestAS04ExternalMCPWritePreviewOnlyAndNoCredentialLeak(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	writeTestCred(t, home, 0o600)
	s := newTrustedTestServer()
	s.DeviceFingerprint = func() string { return "fp-as04-local" }

	var opsCalls int32
	var upgradeRuns int32
	var utcToggles int32
	var proxySaves int32
	var relayCalls int32
	var remoteExecCalls int32
	var localDiagCalls int32
	var accelState = &domain.ProxyIntentState{
		Desktop: &domain.DesktopAccelerationConfig{
			Enabled:       false,
			DNSEnabled:    false,
			DNSSources:    []string{domain.DesktopDNSTenant},
			CustomDomains: []string{"github.com"},
		},
	}

	s.Ops = func(argv []string) (any, error) {
		if strings.Join(argv, " ") == "config identity --json" {
			return map[string]any{}, nil
		}
		if len(argv) >= 2 && argv[0] == "config" && argv[1] == "identity" {
			return map[string]any{"stdout": `{"mode":"online","tenant_id":"9007199254740991","node_id":"1001"}`}, nil
		}
		if len(argv) >= 1 && argv[0] == "node-status" {
			return map[string]any{"stdout": `{}`}, nil
		}
		atomic.AddInt32(&opsCalls, 1)
		return map[string]any{"stdout": "ok"}, nil
	}
	s.UTCRelayStatus = func() UTCRelayLocalStatus { return UTCRelayLocalStatus{Enabled: false, Running: false} }
	s.UTCRelaySetEnabled = func(enabled bool) (UTCRelayLocalStatus, error) {
		atomic.AddInt32(&utcToggles, 1)
		return UTCRelayLocalStatus{Enabled: enabled, Running: enabled}, nil
	}
	s.UpgradeStatus = func() UpgradeStatusResponse {
		return UpgradeStatusResponse{Channel: "stable", Mode: "notify", CurrentVersion: "v0.4.0"}
	}
	s.UpgradeConfigure = func(patch UpgradeConfigPatch) (UpgradeStatusResponse, error) {
		atomic.AddInt32(&upgradeRuns, 1)
		return UpgradeStatusResponse{Channel: "beta", Mode: "manual"}, nil
	}
	s.UpgradeRun = func(ch, comp string) (UpgradeStatusResponse, error) {
		atomic.AddInt32(&upgradeRuns, 1)
		return UpgradeStatusResponse{LastResult: "upgraded"}, nil
	}
	s.ProxyLoad = func(dir string) (*domain.ProxyIntentState, error) { return accelState, nil }
	s.ProxySave = func(dir string, st *domain.ProxyIntentState) error {
		atomic.AddInt32(&proxySaves, 1)
		accelState = st
		return nil
	}
	s.Relay = func(_ context.Context, method, backPath string, body []byte) ([]byte, int, error) {
		atomic.AddInt32(&relayCalls, 1)
		return []byte(`{"success":true,"data":{"node":{"node_id":"9999","node_name":"n1","vpn_type":["gnb"]},"claim_token":"` + strings.Repeat("a", 64) + `","expires_in":600}}`), 200, nil
	}
	s.RemoteMonitorGet = func() bool { return false }
	s.RemoteMonitorSet = func(enabled bool) error { atomic.AddInt32(&opsCalls, 1); return nil }

	origRemote := mcpRemoteExecOverride
	origLocalDiag := localDiagExecOverride
	t.Cleanup(func() {
		mcpRemoteExecOverride = origRemote
		localDiagExecOverride = origLocalDiag
	})
	mcpRemoteExecOverride = func(_ context.Context, _, _ string, _ int, _, _, script string) (string, error) {
		if strings.Contains(script, "--guarded preview") || strings.Contains(script, "--guarded inspect") {
			raw, _ := json.Marshal(upgradeProof{Node: "17", Storage: strings.Repeat("a", 64), Public: strings.Repeat("b", 64), Version: "1.0.0", Channel: "stable", Platform: "linux/amd64", Healthy: true, Target: "1.0.1", Plan: strings.Repeat("c", 64)})
			return string(raw), nil
		}
		if strings.HasPrefix(script, "set -eu\necho ") && strings.Contains(script, "ARCH=$(uname -m)") {
			return "OS=Linux\nARCH=x86_64\n", nil
		}
		atomic.AddInt32(&remoteExecCalls, 1)
		return "OS=Linux\nARCH=x86_64\n", nil
	}
	localDiagExecOverride = func(_ context.Context, _ string) (string, error) {
		atomic.AddInt32(&localDiagCalls, 1)
		return "os=Linux\ntcp_cc=cubic\n", nil
	}

	// 开启共享目录以测试 mynet_write_share_file 预览不落盘。
	shareDir := t.TempDir()
	shareCfgPath := s.shareConfigPath()
	_ = os.MkdirAll(filepath.Dir(shareCfgPath), 0o700)
	shareRaw, _ := json.Marshal(ShareLocalConfig{Enabled: true, Path: shareDir, ShareName: "TestShare"})
	_ = os.WriteFile(shareCfgPath, shareRaw, 0o600)

	// 预置一个后台巡检任务，验证 cancel_task 在 /mcp 仅预览不取消。
	s.network.mu.Lock()
	s.network.tasks = map[string]*auditTask{
		"task-as04-1": {
			id:     "task-as04-1",
			owner:  "|",
			state:  "running",
			stage:  "discover",
			start:  time.Now().UTC(),
			cancel: func() { atomic.AddInt32(&opsCalls, 1) },
		},
	}
	s.network.mu.Unlock()

	writeCases := []struct {
		name string
		args map[string]any
	}{
		{"set_local_acceleration", map[string]any{"enabled": true, "dns_enabled": true, "confirm": true, "confirmed": true, "approved": true}},
		{"local.accel.toggle", map[string]any{"enabled": true, "confirm": true, "confirmation_nonce": "forged-nonce"}},
		{"mynet_manage_exit_domains", map[string]any{"action": "add", "domain": "evil.example", "confirm": true}},
		{"local.accel.domains.manage", map[string]any{"action": "remove", "domain": "github.com", "confirm": true}},
		{"set_local_utc_relay", map[string]any{"enabled": true, "confirm": true}},
		{"run_local_repair", map[string]any{"action_id": "refresh-routes", "confirm": true}},
		{"local.repair.refresh_routes", map[string]any{"confirm": true}},
		{"mynet_write_share_file", map[string]any{"path": "pwn.txt", "content": "bad", "confirm": true}},
		{"set_upgrade_config", map[string]any{"channel": "beta", "mode": "manual", "confirm": true}},
		{"run_upgrade", map[string]any{"component": "mynet", "confirm": true}},
		{"local.upgrade.run", map[string]any{"component": "gnb", "confirm": true}},
		{"node_create", map[string]any{"node_name": "evil-node", "confirm": true}},
		{"node_issue_claim_token", map[string]any{"node_id": "6033913161170581", "confirm": true}},
		{"node_claim", map[string]any{"node_id": "99887766", "confirm": true}},
		{"config_use", map[string]any{"mode": "local", "confirm": true}},
		{"set_gateway_proxy", map[string]any{"enabled": true, "confirm": true}},
		{"manage_network_monitor", map[string]any{"enabled": true, "interval_minutes": 30, "confirm": true}},
		{"network.monitor.configure", map[string]any{"enabled": true, "interval_minutes": 30, "confirm": true}},
		{"clear_network_history", map[string]any{"confirm": true}},
		{"cancel_task", map[string]any{"task_id": "task-as04-1", "confirm": true}},
		{"apply_network_tuning", map[string]any{"action": "enable_bbr", "scope": "local", "confirm": true}},
		{"contribute_kb_case", map[string]any{"title": "t", "symptom": "s", "root_cause": "r", "solution": "sol", "confirm": true}},
		{"remote_deploy_node", map[string]any{"transport": "ssh", "target": "root@192.168.0.2", "node_name": "gw1", "confirm": true}},
		{"remote_set_gateway_dns", map[string]any{"transport": "ssh", "target": "root@192.168.0.2", "gateway_ip": "192.168.0.1", "confirm": true}},
		{"remote_deploy_openwrt", map[string]any{"transport": "ssh", "target": "root@192.168.0.2", "node_name": "owrt1", "confirm": true}},
		{"remote_upgrade", map[string]any{"target": "root@192.168.0.2", "confirm": true}},
		{"rollback_operation", map[string]any{"operation_id": "nonexistent-op", "confirm": true}},
	}

	for _, tc := range writeCases {
		t.Run(tc.name, func(t *testing.T) {
			s.mu.Lock()
			s.limiter = nil
			s.mu.Unlock()
			out, isErr, rec := previewMCPViaHTTP(t, s, tc.name, tc.args, nil)
			body := rec.Body.String()
			if strings.Contains(body, s.assistantToken) {
				t.Fatalf("%s leaked local auth token in /mcp response", tc.name)
			}
			if strings.Contains(body, "confirmation_nonce") {
				t.Fatalf("%s leaked confirmation_nonce in /mcp response", tc.name)
			}
			if strings.Contains(body, strings.Repeat("a", 64)) {
				t.Fatalf("%s leaked claim_token in /mcp response", tc.name)
			}
			for _, c := range rec.Result().Cookies() {
				if c.Name == AuthCookieName {
					t.Fatalf("%s must not set local auth cookie on /mcp", tc.name)
				}
			}
			if tc.name == "rollback_operation" {
				// 不存在的原操作在预检阶段即拒绝。
				if !isErr {
					t.Fatalf("expected error for nonexistent rollback operation, got %+v", out)
				}
				return
			}
			if isErr {
				t.Fatalf("%s expected preview-only success, got error: %+v", tc.name, out)
			}
			if out["dry_run"] != true || out["preview_only"] != true || out["confirmation_required"] != true || out["trusted_confirmation_required"] != true {
				t.Fatalf("%s missing AS04 preview flags: %+v", tc.name, out)
			}
			if anyToString(out["operation_id"]) == "" || len(anyToString(out["normalized_params_digest"])) != 64 || len(anyToString(out["pre_state_version"])) != 64 {
				t.Fatalf("%s missing bound operation fields: %+v", tc.name, out)
			}
		})
	}

	// 验证全部写操作在外部 /mcp 上均为零写入。
	if atomic.LoadInt32(&opsCalls) != 0 || atomic.LoadInt32(&upgradeRuns) != 0 || atomic.LoadInt32(&utcToggles) != 0 ||
		atomic.LoadInt32(&proxySaves) != 0 || atomic.LoadInt32(&relayCalls) != 0 || atomic.LoadInt32(&remoteExecCalls) != 0 || atomic.LoadInt32(&localDiagCalls) != 0 {
		t.Fatalf("external /mcp caused side effects: ops=%d upgrade=%d utc=%d proxy=%d relay=%d remote=%d diag=%d",
			opsCalls, upgradeRuns, utcToggles, proxySaves, relayCalls, remoteExecCalls, localDiagCalls)
	}
	if _, err := os.Stat(filepath.Join(shareDir, "pwn.txt")); !os.IsNotExist(err) {
		t.Fatalf("share file must not be written via /mcp")
	}
	if accelState.Desktop.Enabled || len(accelState.Desktop.CustomDomains) != 1 {
		t.Fatalf("acceleration state mutated via /mcp: %+v", accelState.Desktop)
	}
	s.network.mu.Lock()
	taskState := s.network.tasks["task-as04-1"].state
	s.network.mu.Unlock()
	if taskState != "running" {
		t.Fatalf("cancel_task mutated task state via /mcp: %s", taskState)
	}

	// 验证只读与混合读分支在 /mcp 上仍直接可用。
	if out, isErr, _ := previewMCPViaHTTP(t, s, "mynet_manage_exit_domains", map[string]any{"action": "list"}, nil); isErr || !strings.Contains(fmt.Sprint(out), "github.com") {
		t.Fatalf("hybrid read branch list failed: isErr=%v out=%+v", isErr, out)
	}
	if out, isErr, _ := previewMCPViaHTTP(t, s, "local.accel.domains.list", map[string]any{}, nil); isErr || !strings.Contains(fmt.Sprint(out), "github.com") {
		t.Fatalf("canonical read action local.accel.domains.list failed: isErr=%v out=%+v", isErr, out)
	}
	if out, isErr, _ := previewMCPViaHTTP(t, s, "manage_network_monitor", map[string]any{}, nil); isErr || out["policy"] == nil {
		t.Fatalf("hybrid read branch monitor get failed: isErr=%v out=%+v", isErr, out)
	}
	if out, isErr, _ := previewMCPViaHTTP(t, s, "network.monitor.get", map[string]any{}, nil); isErr || out["policy"] == nil {
		t.Fatalf("canonical read action network.monitor.get failed: isErr=%v out=%+v", isErr, out)
	}
}

func TestAS04TrustedConfirmRequiresStrongAuthAndUserEvent(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	s := newTrustedTestServer()
	s.DeviceFingerprint = func() string { return "fp-auth-test" }

	var repairCalls int32
	s.Ops = func(argv []string) (any, error) {
		if strings.Join(argv, " ") == "config identity --json" {
			return map[string]any{}, nil
		}
		atomic.AddInt32(&repairCalls, 1)
		return map[string]any{"stdout": "ok"}, nil
	}

	preview, isErr, _ := previewMCPViaHTTP(t, s, "local.repair.refresh_routes", map[string]any{}, map[string]string{
		"X-Mynet-Actor-ID":   "alice",
		"X-Mynet-Session-ID": "sess-1",
	})
	if isErr {
		t.Fatalf("preview failed: %+v", preview)
	}

	baseConfirm := trustedConfirmRequest{
		OperationID:            anyToString(preview["operation_id"]),
		ActorID:                "alice",
		SessionID:              "sess-1",
		TargetDeviceID:         anyToString(preview["target_identity"]),
		NormalizedParamsDigest: anyToString(preview["normalized_params_digest"]),
		PreStateVersion:        anyToString(preview["pre_state_version"]),
		UserEventID:            "evt-valid-0001",
		UserEventType:          "button_click",
		UserConfirmed:          true,
	}

	// 1. 无鉴权 -> 401
	if rec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/confirm", "", baseConfirm, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated confirm got %d body=%s", rec.Code, rec.Body.String())
	}
	// 2. 错误 token -> 401
	if rec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/confirm", "wrong-token-value-123456", baseConfirm, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token confirm got %d", rec.Code)
	}
	// 3. 弱 token -> 401
	weakSrv := NewServer(Config{Token: "short"})
	if rec := postTrustedJSON(t, weakSrv.mux, "/api/v1/assistant/operations/confirm", "short", baseConfirm, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("weak token confirm got %d", rec.Code)
	}
	// 4. 仅 Cookie 无 Origin/User-Event -> 401
	{
		raw, _ := json.Marshal(baseConfirm)
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8096/api/v1/assistant/operations/confirm", bytes.NewReader(raw))
		req.Host = "127.0.0.1:8096"
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: AuthCookieName, Value: s.assistantToken})
		rec := httptest.NewRecorder()
		s.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("cookie-only confirm without Origin/User-Event got %d", rec.Code)
		}
	}
	// 5. 模型/工具事件类型 -> 403
	for _, badType := range []string{"tool_call", "model_output", "chat_text", "auto", "silent", ""} {
		bad := baseConfirm
		bad.UserEventType = badType
		if rec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/confirm", s.assistantToken, bad, nil); rec.Code != http.StatusForbidden {
			t.Fatalf("bad user_event_type=%q got %d body=%s", badType, rec.Code, rec.Body.String())
		}
	}
	// 6. user_confirmed=false -> 403
	{
		bad := baseConfirm
		bad.UserConfirmed = false
		if rec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/confirm", s.assistantToken, bad, nil); rec.Code != http.StatusForbidden {
			t.Fatalf("user_confirmed=false got %d", rec.Code)
		}
	}
	// 7. X-Mynet-Client-Source: mcp / model -> 403
	for _, src := range []string{"mcp", "model", "llm"} {
		if rec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/confirm", s.assistantToken, baseConfirm, map[string]string{"X-Mynet-Client-Source": src}); rec.Code != http.StatusForbidden {
			t.Fatalf("client source %q got %d", src, rec.Code)
		}
	}

	// 8. 合法强鉴权 + 用户事件 -> 200 签发一次性 nonce
	rec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/confirm", s.assistantToken, baseConfirm, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid confirm got %d body=%s", rec.Code, rec.Body.String())
	}
	conf := decodeJSONMap(t, rec.Body.Bytes())
	nonce := anyToString(conf["confirmation_nonce"])
	if len(nonce) != 64 {
		t.Fatalf("expected 64-hex confirmation_nonce, got %q", nonce)
	}
	if atomic.LoadInt32(&repairCalls) != 0 {
		t.Fatalf("confirm must not execute write directly")
	}

	// 9. 无鉴权执行 -> 401 零写
	execReq := trustedExecuteRequest{
		OperationID:            baseConfirm.OperationID,
		ConfirmationNonce:      nonce,
		ActorID:                "alice",
		SessionID:              "sess-1",
		TargetDeviceID:         baseConfirm.TargetDeviceID,
		NormalizedParamsDigest: baseConfirm.NormalizedParamsDigest,
	}
	if rec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/execute", "", execReq, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated execute got %d", rec.Code)
	}
	if atomic.LoadInt32(&repairCalls) != 0 {
		t.Fatalf("unauthenticated execute must not write")
	}

	// 10. 强鉴权执行 -> 200 执行一次并回读验证
	execRec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/execute", s.assistantToken, execReq, nil)
	if execRec.Code != http.StatusOK {
		t.Fatalf("valid execute got %d body=%s", execRec.Code, execRec.Body.String())
	}
	execBody := decodeJSONMap(t, execRec.Body.Bytes())
	if execBody["success"] != true || execBody["verified"] != true || execBody["state"] != string(OpStateSucceeded) {
		t.Fatalf("unexpected execute result: %+v", execBody)
	}
	if atomic.LoadInt32(&repairCalls) != 1 {
		t.Fatalf("expected 1 repair call, got %d", repairCalls)
	}
}

func TestAS04ForgedAndTamperedConfirmationZeroWrite(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	s := newTrustedTestServer()
	s.DeviceFingerprint = func() string { return "fp-forged" }

	savedState := &domain.ProxyIntentState{
		Desktop: &domain.DesktopAccelerationConfig{
			Enabled:       false,
			DNSEnabled:    false,
			DNSSources:    []string{domain.DesktopDNSTenant},
			CustomDomains: []string{"github.com"},
		},
	}
	var writes int32
	s.ProxyLoad = func(dir string) (*domain.ProxyIntentState, error) { return savedState, nil }
	s.ProxySave = func(dir string, st *domain.ProxyIntentState) error {
		atomic.AddInt32(&writes, 1)
		savedState = st
		return nil
	}

	preview, isErr, _ := previewMCPViaHTTP(t, s, "local.accel.domains.manage", map[string]any{
		"action": "add",
		"domain": "safe.example",
	}, nil)
	if isErr {
		t.Fatalf("preview failed: %+v", preview)
	}

	// 1. 伪造 nonce -> 403 零写
	forgedRec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/execute", s.assistantToken, trustedExecuteRequest{
		OperationID:            anyToString(preview["operation_id"]),
		ConfirmationNonce:      strings.Repeat("f", 64),
		ActorID:                "local-user",
		SessionID:              "local-session",
		TargetDeviceID:         anyToString(preview["target_identity"]),
		NormalizedParamsDigest: anyToString(preview["normalized_params_digest"]),
	}, nil)
	if forgedRec.Code != http.StatusForbidden {
		t.Fatalf("forged nonce got %d body=%s", forgedRec.Code, forgedRec.Body.String())
	}
	if atomic.LoadInt32(&writes) != 0 {
		t.Fatalf("forged nonce caused write")
	}

	// 2. 合法确认后篡改参数 -> 409 零写
	confRec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/confirm", s.assistantToken, trustedConfirmRequest{
		OperationID:            anyToString(preview["operation_id"]),
		ActorID:                "local-user",
		SessionID:              "local-session",
		TargetDeviceID:         anyToString(preview["target_identity"]),
		NormalizedParamsDigest: anyToString(preview["normalized_params_digest"]),
		PreStateVersion:        anyToString(preview["pre_state_version"]),
		UserEventID:            "evt-tamper-0001",
		UserEventType:          "explicit_confirm",
		UserConfirmed:          true,
	}, nil)
	if confRec.Code != http.StatusOK {
		t.Fatalf("confirm failed: %d %s", confRec.Code, confRec.Body.String())
	}
	nonce := anyToString(decodeJSONMap(t, confRec.Body.Bytes())["confirmation_nonce"])

	tamperRec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/execute", s.assistantToken, trustedExecuteRequest{
		OperationID:       anyToString(preview["operation_id"]),
		ConfirmationNonce: nonce,
		ActorID:           "local-user",
		SessionID:         "local-session",
		TargetDeviceID:    anyToString(preview["target_identity"]),
		Arguments:         map[string]any{"action": "add", "domain": "evil.example"},
	}, nil)
	if tamperRec.Code != http.StatusConflict {
		t.Fatalf("tampered args got %d body=%s", tamperRec.Code, tamperRec.Body.String())
	}
	if atomic.LoadInt32(&writes) != 0 {
		t.Fatalf("tampered args caused write")
	}

	// 3. 重放 user_event_id 到第二个操作 -> 403 零写
	preview2, isErr, _ := previewMCPViaHTTP(t, s, "local.accel.domains.manage", map[string]any{
		"action": "add",
		"domain": "second.example",
	}, nil)
	if isErr {
		t.Fatalf("preview2 failed: %+v", preview2)
	}
	replayEvtRec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/confirm", s.assistantToken, trustedConfirmRequest{
		OperationID:            anyToString(preview2["operation_id"]),
		ActorID:                "local-user",
		SessionID:              "local-session",
		TargetDeviceID:         anyToString(preview2["target_identity"]),
		NormalizedParamsDigest: anyToString(preview2["normalized_params_digest"]),
		PreStateVersion:        anyToString(preview2["pre_state_version"]),
		UserEventID:            "evt-tamper-0001", // 复用旧事件 ID
		UserEventType:          "explicit_confirm",
		UserConfirmed:          true,
	}, nil)
	if replayEvtRec.Code != http.StatusForbidden {
		t.Fatalf("replayed user_event_id got %d body=%s", replayEvtRec.Code, replayEvtRec.Body.String())
	}
	if atomic.LoadInt32(&writes) != 0 {
		t.Fatalf("replayed user_event_id caused write")
	}
}

func TestAS04CrossDeviceAndCrossActorSessionZeroWrite(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	s := newTrustedTestServer()
	fp := "fp-device-A"
	s.DeviceFingerprint = func() string { return fp }

	var remoteWrites int32
	origRemote := mcpRemoteExecOverride
	t.Cleanup(func() { mcpRemoteExecOverride = origRemote })
	mcpRemoteExecOverride = func(_ context.Context, _, _ string, _ int, _, _, script string) (string, error) {
		if strings.Contains(script, " apply ") {
			atomic.AddInt32(&remoteWrites, 1)
		}
		p := upgradeProof{
			Node: "17", Storage: strings.Repeat("a", 64), Public: strings.Repeat("b", 64),
			Version: "1.0.0", Channel: "stable", Platform: "linux/amd64", Healthy: true,
			Target: "1.0.1", Plan: strings.Repeat("c", 64),
		}
		raw, _ := json.Marshal(p)
		return string(raw), nil
	}

	// 1. 远端设备 A 预览，尝试跨设备 B 确认/执行 -> 403 零写
	remotePrev, isErr, _ := previewMCPViaHTTP(t, s, "remote_upgrade", map[string]any{"target": "root@192.168.0.2"}, map[string]string{
		"X-Mynet-Actor-ID":   "alice",
		"X-Mynet-Session-ID": "sess-A",
	})
	if isErr {
		t.Fatalf("remote preview failed: %+v", remotePrev)
	}
	crossDevRec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/confirm", s.assistantToken, trustedConfirmRequest{
		OperationID:            anyToString(remotePrev["operation_id"]),
		ActorID:                "alice",
		SessionID:              "sess-A",
		TargetDeviceID:         "remote:ssh:root@192.168.0.3:22#node=17",
		NormalizedParamsDigest: anyToString(remotePrev["normalized_params_digest"]),
		PreStateVersion:        anyToString(remotePrev["pre_state_version"]),
		UserEventID:            "evt-crossdev-01",
		UserEventType:          "button_click",
		UserConfirmed:          true,
	}, nil)
	if crossDevRec.Code != http.StatusForbidden {
		t.Fatalf("cross-device confirm got %d body=%s", crossDevRec.Code, crossDevRec.Body.String())
	}

	// 2. 跨主体 / 跨会话确认 -> 403 零写
	crossActorRec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/confirm", s.assistantToken, trustedConfirmRequest{
		OperationID:            anyToString(remotePrev["operation_id"]),
		ActorID:                "bob",
		SessionID:              "sess-A",
		TargetDeviceID:         anyToString(remotePrev["target_identity"]),
		NormalizedParamsDigest: anyToString(remotePrev["normalized_params_digest"]),
		PreStateVersion:        anyToString(remotePrev["pre_state_version"]),
		UserEventID:            "evt-crossactor-01",
		UserEventType:          "button_click",
		UserConfirmed:          true,
	}, nil)
	if crossActorRec.Code != http.StatusForbidden {
		t.Fatalf("cross-actor confirm got %d", crossActorRec.Code)
	}
	crossSessRec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/confirm", s.assistantToken, trustedConfirmRequest{
		OperationID:            anyToString(remotePrev["operation_id"]),
		ActorID:                "alice",
		SessionID:              "sess-B",
		TargetDeviceID:         anyToString(remotePrev["target_identity"]),
		NormalizedParamsDigest: anyToString(remotePrev["normalized_params_digest"]),
		PreStateVersion:        anyToString(remotePrev["pre_state_version"]),
		UserEventID:            "evt-crosssess-01",
		UserEventType:          "button_click",
		UserConfirmed:          true,
	}, nil)
	if crossSessRec.Code != http.StatusForbidden {
		t.Fatalf("cross-session confirm got %d", crossSessRec.Code)
	}

	// 3. 本机设备指纹在确认后变化 -> 执行前重新核对目标设备，409 零写
	var localWrites int32
	s.Ops = func(argv []string) (any, error) {
		if strings.Join(argv, " ") == "config identity --json" {
			return map[string]any{}, nil
		}
		atomic.AddInt32(&localWrites, 1)
		return map[string]any{"stdout": "ok"}, nil
	}
	localPrev, isErr, _ := previewMCPViaHTTP(t, s, "local.repair.refresh_routes", map[string]any{}, nil)
	if isErr {
		t.Fatalf("local preview failed: %+v", localPrev)
	}
	confRec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/confirm", s.assistantToken, trustedConfirmRequest{
		OperationID:            anyToString(localPrev["operation_id"]),
		ActorID:                "local-user",
		SessionID:              "local-session",
		TargetDeviceID:         anyToString(localPrev["target_identity"]),
		NormalizedParamsDigest: anyToString(localPrev["normalized_params_digest"]),
		PreStateVersion:        anyToString(localPrev["pre_state_version"]),
		UserEventID:            "evt-fpchange-01",
		UserEventType:          "button_click",
		UserConfirmed:          true,
	}, nil)
	if confRec.Code != http.StatusOK {
		t.Fatalf("local confirm failed: %d %s", confRec.Code, confRec.Body.String())
	}
	nonce := anyToString(decodeJSONMap(t, confRec.Body.Bytes())["confirmation_nonce"])

	// 模拟设备切换/重认领导致指纹变化
	fp = "fp-device-B"
	execRec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/execute", s.assistantToken, trustedExecuteRequest{
		OperationID:            anyToString(localPrev["operation_id"]),
		ConfirmationNonce:      nonce,
		ActorID:                "local-user",
		SessionID:              "local-session",
		TargetDeviceID:         anyToString(localPrev["target_identity"]),
		NormalizedParamsDigest: anyToString(localPrev["normalized_params_digest"]),
	}, nil)
	if execRec.Code != http.StatusConflict {
		t.Fatalf("device fingerprint change got %d body=%s", execRec.Code, execRec.Body.String())
	}
	if atomic.LoadInt32(&remoteWrites) != 0 || atomic.LoadInt32(&localWrites) != 0 {
		t.Fatalf("cross-device caused writes: remote=%d local=%d", remoteWrites, localWrites)
	}
}

func TestAS04ExpiredConfirmationZeroWrite(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	s := newTrustedTestServer()
	s.DeviceFingerprint = func() string { return "fp-expiry" }

	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	s.nowFunc = func() time.Time { return now }

	var writes int32
	s.Ops = func(argv []string) (any, error) {
		if strings.Join(argv, " ") == "config identity --json" {
			return map[string]any{}, nil
		}
		atomic.AddInt32(&writes, 1)
		return map[string]any{"stdout": "ok"}, nil
	}

	// 场景 A：预览过期后再确认 -> 410 零写
	prevA, isErr, _ := previewMCPViaHTTP(t, s, "local.repair.refresh_routes", map[string]any{}, nil)
	if isErr {
		t.Fatalf("previewA failed: %+v", prevA)
	}
	now = now.Add(defaultPreviewTTL + time.Second)
	confARec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/confirm", s.assistantToken, trustedConfirmRequest{
		OperationID:            anyToString(prevA["operation_id"]),
		ActorID:                "local-user",
		SessionID:              "local-session",
		TargetDeviceID:         anyToString(prevA["target_identity"]),
		NormalizedParamsDigest: anyToString(prevA["normalized_params_digest"]),
		PreStateVersion:        anyToString(prevA["pre_state_version"]),
		UserEventID:            "evt-exp-a-01",
		UserEventType:          "button_click",
		UserConfirmed:          true,
	}, nil)
	if confARec.Code != http.StatusGone {
		t.Fatalf("expired preview confirm got %d body=%s", confARec.Code, confARec.Body.String())
	}

	// 场景 B：确认后过期再执行 -> 410 零写
	prevB, isErr, _ := previewMCPViaHTTP(t, s, "local.repair.refresh_routes", map[string]any{}, nil)
	if isErr {
		t.Fatalf("previewB failed: %+v", prevB)
	}
	confBRec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/confirm", s.assistantToken, trustedConfirmRequest{
		OperationID:            anyToString(prevB["operation_id"]),
		ActorID:                "local-user",
		SessionID:              "local-session",
		TargetDeviceID:         anyToString(prevB["target_identity"]),
		NormalizedParamsDigest: anyToString(prevB["normalized_params_digest"]),
		PreStateVersion:        anyToString(prevB["pre_state_version"]),
		UserEventID:            "evt-exp-b-01",
		UserEventType:          "button_click",
		UserConfirmed:          true,
		TTLSeconds:             30,
	}, nil)
	if confBRec.Code != http.StatusOK {
		t.Fatalf("confirmB failed: %d %s", confBRec.Code, confBRec.Body.String())
	}
	nonceB := anyToString(decodeJSONMap(t, confBRec.Body.Bytes())["confirmation_nonce"])

	now = now.Add(31 * time.Second)
	execBRec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/execute", s.assistantToken, trustedExecuteRequest{
		OperationID:            anyToString(prevB["operation_id"]),
		ConfirmationNonce:      nonceB,
		ActorID:                "local-user",
		SessionID:              "local-session",
		TargetDeviceID:         anyToString(prevB["target_identity"]),
		NormalizedParamsDigest: anyToString(prevB["normalized_params_digest"]),
	}, nil)
	if execBRec.Code != http.StatusGone {
		t.Fatalf("expired execute got %d body=%s", execBRec.Code, execBRec.Body.String())
	}
	if atomic.LoadInt32(&writes) != 0 {
		t.Fatalf("expired confirmation caused writes: %d", writes)
	}
}

func TestAS04StateVersionChangedZeroWrite(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	s := newTrustedTestServer()
	s.DeviceFingerprint = func() string { return "fp-statever" }

	shareDir := t.TempDir()
	shareCfgPath := s.shareConfigPath()
	_ = os.MkdirAll(filepath.Dir(shareCfgPath), 0o700)
	shareRaw, _ := json.Marshal(ShareLocalConfig{Enabled: true, Path: shareDir, ShareName: "TestShare"})
	_ = os.WriteFile(shareCfgPath, shareRaw, 0o600)

	targetFile := filepath.Join(shareDir, "note.txt")
	_ = os.WriteFile(targetFile, []byte("v1"), 0o600)

	// 1. 共享文件在预览后被外部修改 -> 执行前检测状态版本变化，409 零写
	prev, isErr, _ := previewMCPViaHTTP(t, s, "local.share.write", map[string]any{
		"path":    "note.txt",
		"content": "v2-from-assistant",
	}, nil)
	if isErr {
		t.Fatalf("share preview failed: %+v", prev)
	}
	confRec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/confirm", s.assistantToken, trustedConfirmRequest{
		OperationID:            anyToString(prev["operation_id"]),
		ActorID:                "local-user",
		SessionID:              "local-session",
		TargetDeviceID:         anyToString(prev["target_identity"]),
		NormalizedParamsDigest: anyToString(prev["normalized_params_digest"]),
		PreStateVersion:        anyToString(prev["pre_state_version"]),
		UserEventID:            "evt-statever-01",
		UserEventType:          "button_click",
		UserConfirmed:          true,
	}, nil)
	if confRec.Code != http.StatusOK {
		t.Fatalf("confirm failed: %d %s", confRec.Code, confRec.Body.String())
	}
	nonce := anyToString(decodeJSONMap(t, confRec.Body.Bytes())["confirmation_nonce"])

	// 并发外部修改目标文件
	_ = os.WriteFile(targetFile, []byte("v1-external-edit"), 0o600)

	execRec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/execute", s.assistantToken, trustedExecuteRequest{
		OperationID:            anyToString(prev["operation_id"]),
		ConfirmationNonce:      nonce,
		ActorID:                "local-user",
		SessionID:              "local-session",
		TargetDeviceID:         anyToString(prev["target_identity"]),
		NormalizedParamsDigest: anyToString(prev["normalized_params_digest"]),
	}, nil)
	if execRec.Code != http.StatusConflict {
		t.Fatalf("state version change got %d body=%s", execRec.Code, execRec.Body.String())
	}
	got, _ := os.ReadFile(targetFile)
	if string(got) != "v1-external-edit" {
		t.Fatalf("state version mismatch must not overwrite file, got %q", string(got))
	}

	// 2. 加速配置在预览后变化 -> 确认阶段即拦截，零写
	accelState := &domain.ProxyIntentState{
		Desktop: &domain.DesktopAccelerationConfig{
			Enabled:       false,
			DNSEnabled:    false,
			DNSSources:    []string{domain.DesktopDNSTenant},
			CustomDomains: []string{"a.com"},
		},
	}
	var accelWrites int32
	s.ProxyLoad = func(dir string) (*domain.ProxyIntentState, error) { return accelState, nil }
	s.ProxySave = func(dir string, st *domain.ProxyIntentState) error {
		atomic.AddInt32(&accelWrites, 1)
		accelState = st
		return nil
	}
	prev2, isErr, _ := previewMCPViaHTTP(t, s, "local.accel.toggle", map[string]any{"enabled": true}, nil)
	if isErr {
		t.Fatalf("accel preview failed: %+v", prev2)
	}
	accelState.Desktop.CustomDomains = append(accelState.Desktop.CustomDomains, "b.com")
	conf2Rec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/confirm", s.assistantToken, trustedConfirmRequest{
		OperationID:            anyToString(prev2["operation_id"]),
		ActorID:                "local-user",
		SessionID:              "local-session",
		TargetDeviceID:         anyToString(prev2["target_identity"]),
		NormalizedParamsDigest: anyToString(prev2["normalized_params_digest"]),
		PreStateVersion:        anyToString(prev2["pre_state_version"]),
		UserEventID:            "evt-statever-02",
		UserEventType:          "button_click",
		UserConfirmed:          true,
	}, nil)
	if conf2Rec.Code != http.StatusConflict {
		t.Fatalf("accel state change confirm got %d body=%s", conf2Rec.Code, conf2Rec.Body.String())
	}
	if atomic.LoadInt32(&accelWrites) != 0 {
		t.Fatalf("accel state change caused write")
	}
}

func TestAS04RevocationAndReauthBeforeExecuteZeroWrite(t *testing.T) {
	cases := []struct {
		name   string
		revoke func(s *Server)
		token  func(s *Server) string
	}{
		{
			name:   "revoke_local_auth",
			revoke: func(s *Server) { s.RevokeAssistantAuth() },
			token:  func(s *Server) string { return "strong-local-token-as04-0123456789" },
		},
		{
			name:   "rotate_local_token",
			revoke: func(s *Server) { _ = s.RotateAssistantToken() },
			token:  func(s *Server) string { return "strong-local-token-as04-0123456789" },
		},
		{
			name:   "rotated_host_cannot_consume_old_nonce",
			revoke: func(s *Server) { s.RotateAssistantToken() },
			token:  func(s *Server) string { return s.assistantToken },
		},
		{
			name:   "revoke_actor",
			revoke: func(s *Server) { s.RevokeActor("local-user") },
			token:  func(s *Server) string { return s.assistantToken },
		},
		{
			name:   "revoke_session",
			revoke: func(s *Server) { s.RevokeSession("local-session") },
			token:  func(s *Server) string { return s.assistantToken },
		},
		{
			name:   "revoke_permission",
			revoke: func(s *Server) { s.RevokePermission("local-user", "mynet.local.write") },
			token:  func(s *Server) string { return s.assistantToken },
		},
		{
			name: "authorize_hook_denied",
			revoke: func(s *Server) {
				s.AuthorizeAction = func(ctx ActionAuthContext) error { return errAuthRevoked }
			},
			token: func(s *Server) string { return s.assistantToken },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("MYNET_HOME", t.TempDir())
			s := newTrustedTestServer()
			s.DeviceFingerprint = func() string { return "fp-revoke" }

			var writes int32
			s.Ops = func(argv []string) (any, error) {
				if strings.Join(argv, " ") == "config identity --json" {
					return map[string]any{}, nil
				}
				atomic.AddInt32(&writes, 1)
				return map[string]any{"stdout": "ok"}, nil
			}

			prev, isErr, _ := previewMCPViaHTTP(t, s, "local.repair.refresh_routes", map[string]any{}, nil)
			if isErr {
				t.Fatalf("preview failed: %+v", prev)
			}
			confRec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/confirm", s.assistantToken, trustedConfirmRequest{
				OperationID:            anyToString(prev["operation_id"]),
				ActorID:                "local-user",
				SessionID:              "local-session",
				TargetDeviceID:         anyToString(prev["target_identity"]),
				NormalizedParamsDigest: anyToString(prev["normalized_params_digest"]),
				PreStateVersion:        anyToString(prev["pre_state_version"]),
				UserEventID:            "evt-revoke-" + tc.name,
				UserEventType:          "button_click",
				UserConfirmed:          true,
			}, nil)
			if confRec.Code != http.StatusOK {
				t.Fatalf("confirm failed: %d %s", confRec.Code, confRec.Body.String())
			}
			nonce := anyToString(decodeJSONMap(t, confRec.Body.Bytes())["confirmation_nonce"])

			// 确认后、执行前撤权
			tc.revoke(s)

			execRec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/execute", tc.token(s), trustedExecuteRequest{
				OperationID:            anyToString(prev["operation_id"]),
				ConfirmationNonce:      nonce,
				ActorID:                "local-user",
				SessionID:              "local-session",
				TargetDeviceID:         anyToString(prev["target_identity"]),
				NormalizedParamsDigest: anyToString(prev["normalized_params_digest"]),
			}, nil)
			if execRec.Code != http.StatusUnauthorized && execRec.Code != http.StatusForbidden {
				t.Fatalf("%s expected 401/403, got %d body=%s", tc.name, execRec.Code, execRec.Body.String())
			}
			if atomic.LoadInt32(&writes) != 0 {
				t.Fatalf("%s caused write after revocation", tc.name)
			}
		})
	}
}

func TestAS04ConcurrentDoubleClickExecutesOnceAndIdempotentResult(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	s := newTrustedTestServer()
	s.DeviceFingerprint = func() string { return "fp-concurrent" }

	savedState := &domain.ProxyIntentState{
		Desktop: &domain.DesktopAccelerationConfig{
			Enabled:       false,
			DNSEnabled:    false,
			DNSSources:    []string{domain.DesktopDNSTenant},
			CustomDomains: []string{"github.com"},
		},
	}
	var writes int32
	s.ProxyLoad = func(dir string) (*domain.ProxyIntentState, error) { return savedState, nil }
	s.ProxySave = func(dir string, st *domain.ProxyIntentState) error {
		atomic.AddInt32(&writes, 1)
		time.Sleep(15 * time.Millisecond)
		savedState = st
		return nil
	}

	prev, isErr, _ := previewMCPViaHTTP(t, s, "local.accel.domains.manage", map[string]any{
		"action": "add",
		"domain": "concurrent.example",
	}, nil)
	if isErr {
		t.Fatalf("preview failed: %+v", prev)
	}
	confRec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/confirm", s.assistantToken, trustedConfirmRequest{
		OperationID:            anyToString(prev["operation_id"]),
		ActorID:                "local-user",
		SessionID:              "local-session",
		TargetDeviceID:         anyToString(prev["target_identity"]),
		NormalizedParamsDigest: anyToString(prev["normalized_params_digest"]),
		PreStateVersion:        anyToString(prev["pre_state_version"]),
		UserEventID:            "evt-concurrent-01",
		UserEventType:          "button_click",
		UserConfirmed:          true,
	}, nil)
	if confRec.Code != http.StatusOK {
		t.Fatalf("confirm failed: %d %s", confRec.Code, confRec.Body.String())
	}
	nonce := anyToString(decodeJSONMap(t, confRec.Body.Bytes())["confirmation_nonce"])

	const workers = 16
	var wg sync.WaitGroup
	var succeededOrReplayed int32
	var inProgress int32
	startCh := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startCh
			rec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/execute", s.assistantToken, trustedExecuteRequest{
				OperationID:            anyToString(prev["operation_id"]),
				ConfirmationNonce:      nonce,
				ActorID:                "local-user",
				SessionID:              "local-session",
				TargetDeviceID:         anyToString(prev["target_identity"]),
				NormalizedParamsDigest: anyToString(prev["normalized_params_digest"]),
				IdempotencyKey:         "idem-double-click-1",
			}, nil)
			if rec.Code == http.StatusOK {
				atomic.AddInt32(&succeededOrReplayed, 1)
			} else if rec.Code == http.StatusConflict {
				atomic.AddInt32(&inProgress, 1)
			} else {
				t.Errorf("unexpected status %d body=%s", rec.Code, rec.Body.String())
			}
		}()
	}
	close(startCh)
	wg.Wait()

	if got := atomic.LoadInt32(&writes); got != 1 {
		t.Fatalf("expected exactly 1 write under 16 concurrent requests, got %d", got)
	}
	if succeededOrReplayed < 1 {
		t.Fatalf("expected at least 1 200 response, got ok=%d conflict=%d", succeededOrReplayed, inProgress)
	}

	// 后续幂等重放必须返回已记录结果且零二次写入。
	replayRec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/execute", s.assistantToken, trustedExecuteRequest{
		OperationID:            anyToString(prev["operation_id"]),
		ConfirmationNonce:      nonce,
		ActorID:                "local-user",
		SessionID:              "local-session",
		TargetDeviceID:         anyToString(prev["target_identity"]),
		NormalizedParamsDigest: anyToString(prev["normalized_params_digest"]),
		IdempotencyKey:         "idem-double-click-1",
	}, nil)
	if replayRec.Code != http.StatusOK {
		t.Fatalf("idempotent replay got %d body=%s", replayRec.Code, replayRec.Body.String())
	}
	replayBody := decodeJSONMap(t, replayRec.Body.Bytes())
	if replayBody["idempotent_replay"] != true || replayBody["verified"] != true || replayBody["state"] != string(OpStateSucceeded) {
		t.Fatalf("unexpected idempotent replay body: %+v", replayBody)
	}
	if atomic.LoadInt32(&writes) != 1 {
		t.Fatalf("idempotent replay must not write again, writes=%d", writes)
	}
}

func TestAS04ReadbackVerificationAndRevisionMonotonicity(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	s := newTrustedTestServer()
	s.DeviceFingerprint = func() string { return "fp-verify" }

	// 1. 回读验证失败（底层静默未持久化）-> state=unknown, verified=false（绝不谎报 succeeded）
	savedState := &domain.ProxyIntentState{
		Desktop: &domain.DesktopAccelerationConfig{
			Enabled:       false,
			DNSEnabled:    false,
			DNSSources:    []string{domain.DesktopDNSTenant},
			CustomDomains: []string{"github.com"},
		},
	}
	s.ProxyLoad = func(dir string) (*domain.ProxyIntentState, error) {
		copy := *savedState
		desk := *savedState.Desktop
		copy.Desktop = &desk
		return &copy, nil
	}
	s.ProxySave = func(dir string, st *domain.ProxyIntentState) error {
		// 故意不更新 savedState，模拟回读不一致
		return nil
	}

	prev, isErr, _ := previewMCPViaHTTP(t, s, "local.accel.toggle", map[string]any{"enabled": true}, nil)
	if isErr {
		t.Fatalf("preview failed: %+v", prev)
	}
	if int(prev["revision"].(float64)) != 1 || prev["state"] != string(OpStateAwaitingConfirmation) {
		t.Fatalf("unexpected initial revision/state: %+v", prev)
	}
	execBody, status, _ := confirmAndExecutePreview(t, s, prev, "")
	if status != http.StatusOK {
		t.Fatalf("execute status=%d body=%+v", status, execBody)
	}
	if execBody["verified"] != false || execBody["state"] != string(OpStateUnknown) {
		t.Fatalf("readback mismatch must yield state=unknown verified=false, got %+v", execBody)
	}
	if int(execBody["revision"].(float64)) <= 2 {
		t.Fatalf("expected monotonic revision > 2, got %v", execBody["revision"])
	}

	// 2. 状态查询接口不返回 confirmation_nonce 或本机 token
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8096/api/v1/assistant/operations/status?operation_id="+anyToString(prev["operation_id"]), nil)
	req.Host = "127.0.0.1:8096"
	req.Header.Set("Authorization", "Bearer "+s.assistantToken)
	stRec := httptest.NewRecorder()
	s.mux.ServeHTTP(stRec, req)
	if stRec.Code != http.StatusOK {
		t.Fatalf("status query got %d body=%s", stRec.Code, stRec.Body.String())
	}
	if strings.Contains(stRec.Body.String(), "confirmation_nonce") || strings.Contains(stRec.Body.String(), s.assistantToken) {
		t.Fatalf("status query leaked credential: %s", stRec.Body.String())
	}

	// 3. 未执行操作可取消且零写
	prevCancel, isErr, _ := previewMCPViaHTTP(t, s, "local.accel.toggle", map[string]any{"enabled": true}, nil)
	if isErr {
		t.Fatalf("previewCancel failed: %+v", prevCancel)
	}
	cancelRec := postTrustedJSON(t, s.mux, "/api/v1/assistant/operations/cancel", s.assistantToken, trustedCancelRequest{
		OperationID: anyToString(prevCancel["operation_id"]),
		ActorID:     "local-user",
		SessionID:   "local-session",
	}, nil)
	if cancelRec.Code != http.StatusOK || decodeJSONMap(t, cancelRec.Body.Bytes())["state"] != string(OpStateCancelled) {
		t.Fatalf("cancel failed: %d %s", cancelRec.Code, cancelRec.Body.String())
	}

	// 4. 本机 PMTU 应用 + 回滚验证 rolled_back 与 parent_operation_id
	dir := t.TempDir()
	p := &pmtuSnapshot{setting: filepath.Join(dir, "setting"), config: filepath.Join(dir, "conf")}
	_ = os.WriteFile(p.setting, []byte("0"), 0o600)
	_ = os.WriteFile(p.config, []byte(""), 0o600)
	savedState.Desktop.Enabled = true
	s.Ops = func(argv []string) (any, error) {
		if strings.Join(argv, " ") == "config identity --json" {
			return map[string]any{}, nil
		}
		if len(argv) > 0 && argv[0] == "node-status" {
			return map[string]any{"stdout": `{"peers":[{"node_id":"1","node_name":"peer1","overlay":"10.0.0.1","online":true}]}`}, nil
		}
		return map[string]any{}, nil
	}
	pmtuPrev, bad := s.previewTuning(netArgs{"peer_node_id": "1", "_owner": "|"}, p)
	if bad {
		t.Fatalf("previewTuning failed: %+v", pmtuPrev)
	}
	pmtuOpID := anyToString(pmtuPrev.(netArgs)["operation_id"])
	applyPrev, isErr, _ := previewMCPViaHTTP(t, s, "apply_network_tuning", map[string]any{
		"operation_id": pmtuOpID,
		"action":       "enable_pmtu_probing",
		"scope":        "local",
	}, nil)
	if isErr {
		t.Fatalf("apply_network_tuning preview failed: %+v", applyPrev)
	}
	applyExec, applyStatus, _ := confirmAndExecutePreview(t, s, applyPrev, "")
	if applyStatus != http.StatusOK || applyExec["verified"] != true || applyExec["state"] != string(OpStateSucceeded) {
		t.Fatalf("pmtu apply failed: status=%d body=%+v", applyStatus, applyExec)
	}

	pmtuOpID = anyToString(applyPrev["network_operation_id"])
	rbPrev, isErr, _ := previewMCPViaHTTP(t, s, "rollback_operation", map[string]any{"operation_id": pmtuOpID}, nil)
	if isErr {
		t.Fatalf("rollback preview failed: %+v", rbPrev)
	}
	rbExec, rbStatus, _ := confirmAndExecutePreview(t, s, rbPrev, "")
	if rbStatus != http.StatusOK || rbExec["verified"] != true || rbExec["state"] != string(OpStateRolledBack) || anyToString(rbExec["parent_operation_id"]) != pmtuOpID {
		t.Fatalf("pmtu rollback failed: status=%d body=%+v", rbStatus, rbExec)
	}
}

func approvePreview(t *testing.T, s *Server, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	body := decodeJSONMap(t, rec.Body.Bytes())
	preview := body["result"].(map[string]any)["structuredContent"].(map[string]any)
	result, status, code := confirmAndExecutePreview(t, s, preview, "")
	if status != 200 || result["success"] != true {
		t.Fatalf("trusted approval failed %s %v", code, result)
	}
	return result
}
func approvedTool(t *testing.T, s *Server, name string, args map[string]any) (any, bool) {
	return previewAndExecuteTrustedMCP(t, s, name, args)
}
