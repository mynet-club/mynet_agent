package localapi

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func callMCPToolForTest(t *testing.T, s *Server, name string, args map[string]any) (string, bool) {
	t.Helper()
	rec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      10,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      name,
			"arguments": args,
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("tools/call %s http=%d body=%s", name, rec.Code, rec.Body.String())
	}
	var resp struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
		Error *mcpRPCError `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if resp.Error != nil {
		t.Fatalf("unexpected rpc error: %+v", resp.Error)
	}
	if len(resp.Result.Content) == 0 {
		t.Fatalf("empty content for %s", name)
	}
	if !resp.Result.IsError && (name == "config_use" || name == "node_create" || name == "node_issue_claim_token" || args["confirm"] == true) {
		result := approvePreview(t, s, rec)
		b, _ := json.Marshal(result["result"])
		return string(b), false
	}
	return resp.Result.Content[0].Text, resp.Result.IsError
}

func writeTestCred(t *testing.T, home string, perm os.FileMode) string {
	t.Helper()
	confDir := filepath.Join(home, "conf")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rawToken := "2044|" + "fzyCLssSecretTokenValue1234567890abcdef" // GUARD-OK A1: 单测脱敏假凭据
	cred := map[string]any{
		"user_id":                  "3844197700300659",
		"user_email":               "tester@example.com",
		"token":                    rawToken,
		"refresh_token":            "SuperSecret" + "RefreshTokenValue9876543210", // GUARD-OK A1: 单测脱敏假凭据
		"tenant_id":                "9007199254740991",
		"auth_token_expires_at":    "2026-12-12T00:00:00Z",
		"refresh_token_expires_at": "2026-12-18T00:00:00Z",
	}
	b, _ := json.Marshal(cred)
	p := filepath.Join(confDir, "credential.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if perm != 0o600 {
		if err := os.Chmod(p, perm); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(p, 0o600) })
	}
	return rawToken
}

func TestMCPAuthStatusDistinguishesUnauthenticatedAndPermissionDenied(t *testing.T) {
	// 1) 未登录
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	s := NewServer(Config{})

	txt, isErr := callMCPToolForTest(t, s, "auth_status", nil)
	if isErr {
		t.Fatalf("expected non-error for not logged in, got %s", txt)
	}
	if !strings.Contains(txt, `"logged_in":false`) || !strings.Contains(txt, `"permission_denied":false`) {
		t.Fatalf("unexpected not-logged-in output: %s", txt)
	}

	// 2) 已登录且脱敏
	rawToken := writeTestCred(t, home, 0o600)
	txt, isErr = callMCPToolForTest(t, s, "auth_status", nil)
	if isErr {
		t.Fatalf("auth_status failed: %s", txt)
	}
	if strings.Contains(txt, rawToken) || strings.Contains(txt, "SuperSecretRefreshToken") {
		t.Fatalf("auth_status leaked raw token: %s", txt)
	}
	if !strings.Contains(txt, `"user_email":"tester@example.com"`) || !strings.Contains(txt, `"tenant_id":"9007199254740991"`) {
		t.Fatalf("missing user/tenant fields: %s", txt)
	}

	// 3) 权限不足（非 root 时）：不得报未登录，必须报需 root/sudo
	if os.Geteuid() != 0 {
		_ = os.Chmod(filepath.Join(home, "conf", "credential.json"), 0o000)
		txt, isErr = callMCPToolForTest(t, s, "auth_status", nil)
		if !isErr || !strings.Contains(txt, `"permission_denied":true`) || !strings.Contains(txt, "root") {
			t.Fatalf("expected permission_denied with root hint, got isErr=%v txt=%s", isErr, txt)
		}
	}
}

func TestMCPNodeLifecycleRejectsUnauthenticatedAndInvalidInputs(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	s := NewServer(Config{})

	opsCalled := false
	s.Ops = func(argv []string) (any, error) {
		opsCalled = true
		return map[string]any{"stdout": "ok"}, nil
	}

	// 未登录调用 node_list / node_create / node_claim 必须明确拒绝
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{"node_list", nil},
		{"node_create", map[string]any{"node_name": "test-node"}},
		{"node_claim", map[string]any{"node_id": "123456"}},
	} {
		txt, isErr := callMCPToolForTest(t, s, tc.name, tc.args)
		if !isErr || !strings.Contains(txt, "未登录") {
			t.Fatalf("%s when unauthenticated: expected isErr & 未登录, got isErr=%v txt=%s", tc.name, isErr, txt)
		}
	}

	// 反证：--help / - 开头 node_id / 非 64-hex token 必须被拒绝且不调 Ops
	writeTestCred(t, home, 0o600)
	for _, badArgs := range []map[string]any{
		{"node_id": "--help", "confirm": true},
		{"node_id": "../evil", "confirm": true},
		{"token": "not-64-hex", "confirm": true},
		{"token": "-abcdef", "confirm": true},
	} {
		txt, isErr := callMCPToolForTest(t, s, "node_claim", badArgs)
		if !isErr {
			t.Fatalf("expected rejection for %+v, got %s", badArgs, txt)
		}
		if opsCalled {
			t.Fatalf("Ops must NOT be called for invalid args %+v", badArgs)
		}
	}
}

func TestMCPNodeCreateClaimConfirmCheckAndConfigUse(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	rawToken := writeTestCred(t, home, 0o600)
	s := NewServer(Config{})

	s.Relay = func(_ context.Context, method, backPath string, body []byte) ([]byte, int, error) {
		if method == http.MethodPost && backPath == "/api/v1/nodes/quick-create" {
			return []byte(`{"success":true,"data":{"node":{"node_id":99887766,"node_name":"mcp-mac","vpn_type":["gnb"],"node_ip":"10.182.236.201"}}}`), 200, nil
		}
		if method == http.MethodGet && backPath == "/api/v1/nodes" {
			return []byte(`{"success":true,"data":{"nodes":{"data":[{"node_id":99887766,"node_name":"mcp-mac","vpn_type":["gnb"],"node_ip":179764425,"node_status":1}]}}}`), 200, nil
		}
		return []byte(`{"success":false,"message":"unexpected path"}`), 404, nil
	}

	var calls [][]string
	s.Ops = func(argv []string) (any, error) {
		calls = append(calls, append([]string(nil), argv...))
		if len(argv) >= 2 && argv[0] == "config" && argv[1] == "identity" {
			return map[string]any{"stdout": `{"mode":"online","tenant_id":"9007199254740991","node_id":"3764021915150630"}`}, nil
		}
		if len(argv) >= 2 && argv[0] == "node" && argv[1] == "claim" {
			// 模拟输出中意外出现 token 与私钥时必须被脱敏
			pem := "-----BEGIN " + "PRIVATE KEY-----\nSECRET\n-----END " + "PRIVATE KEY-----"
			return map[string]any{
				"stdout": "claimed 99887766 token=" + rawToken + " " + pem, // GUARD-OK A1: 单测脱敏断言
			}, nil
		}
		return map[string]any{"stdout": "check ok"}, nil
	}

	// 1) node_create
	txt, isErr := callMCPToolForTest(t, s, "node_create", map[string]any{"node_name": "mcp-mac", "vpn_type": "gnb"})
	if isErr || !strings.Contains(txt, `"node_id":"99887766"`) {
		t.Fatalf("node_create failed: isErr=%v txt=%s", isErr, txt)
	}

	// 2) node_list
	txt, isErr = callMCPToolForTest(t, s, "node_list", nil)
	if isErr || !strings.Contains(txt, `"node_id":"99887766"`) || !strings.Contains(txt, `"overlay_ip":"10.182.252.201"`) {
		t.Fatalf("node_list failed: isErr=%v txt=%s", isErr, txt)
	}

	// 3) node_claim 未传 confirm -> 必须返回二次确认，不执行 claim
	calls = nil
	txt, isErr = callMCPToolForTest(t, s, "node_claim", map[string]any{"node_id": "99887766"})
	if isErr || !strings.Contains(txt, `"confirmation_required":true`) || !strings.Contains(txt, `"recoverable_via":"config_use"`) {
		t.Fatalf("expected confirmation_required, got isErr=%v txt=%s", isErr, txt)
	}
	for _, c := range calls {
		if len(c) >= 2 && c[0] == "node" && c[1] == "claim" {
			t.Fatalf("claim should not run without confirm=true")
		}
	}

	// 4) node_claim confirm=true -> 执行 claim + check，且输出无明文 token/私钥
	calls = nil
	txt, isErr = callMCPToolForTest(t, s, "node_claim", map[string]any{"node_id": "99887766", "confirm": true})
	if isErr {
		t.Fatalf("node_claim failed: %s", txt)
	}
	if strings.Contains(txt, rawToken) || strings.Contains(txt, "SECRET") {
		t.Fatalf("node_claim leaked secret: %s", txt)
	}
	sawClaim, sawCheck := false, false
	for _, c := range calls {
		if len(c) >= 3 && c[0] == "node" && c[1] == "claim" && c[2] == "99887766" {
			sawClaim = true
		}
		if len(c) >= 1 && c[0] == "check" {
			sawCheck = true
		}
	}
	if !sawClaim || !sawCheck {
		t.Fatalf("expected claim + check calls, got %+v", calls)
	}

	// 5) config_use 切回旧节点
	calls = nil
	txt, isErr = callMCPToolForTest(t, s, "config_use", map[string]any{
		"mode":      "online",
		"tenant_id": "9007199254740991",
		"node_id":   "3764021915150630",
	})
	if isErr {
		t.Fatalf("config_use failed: %s", txt)
	}
	var changes [][]string
	for _, argv := range calls {
		if strings.Join(argv, " ") != "config identity --json" {
			changes = append(changes, argv)
		}
	}
	if len(changes) != 1 || strings.Join(changes[0], " ") != "config use online --tenant 9007199254740991 --node 3764021915150630" {
		t.Fatalf("unexpected config_use argv: %+v", calls)
	}
}

func TestMCPNodeIssueClaimToken(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	writeTestCred(t, home, 0o600)
	s := NewServer(Config{})

	token := strings.Repeat("a1", 32) // 64 hex
	var gotCall string
	s.Relay = func(_ context.Context, method, backPath string, _ []byte) ([]byte, int, error) {
		gotCall = method + " " + backPath
		return []byte(`{"success":true,"data":{"node_id":6033913161170581,"node_name":"xiaomi_15s_pro","claim_token":"` + token + `","expires_in":600,"back_pub_hex":"ff"}}`), 200, nil
	}

	txt, isErr := callMCPToolForTest(t, s, "node_issue_claim_token", map[string]any{"node_id": "6033913161170581"})
	if isErr {
		t.Fatalf("node_issue_claim_token failed: %s", txt)
	}
	if gotCall != "POST /api/v1/nodes/6033913161170581/claim-token" {
		t.Fatalf("unexpected backend call: %q", gotCall)
	}
	if !strings.Contains(txt, token) {
		t.Fatalf("claim_token 未透出: %s", txt)
	}
	if !strings.Contains(txt, `"claim_payload":"mynet://claim?`) {
		t.Fatalf("缺少二维码载荷: %s", txt)
	}
	// 载荷必须带 node=<id>，手机端才能在消费 token 前判断本机是否已有该设备
	if !strings.Contains(txt, "node=6033913161170581") {
		t.Fatalf("二维码载荷缺少 node 参数: %s", txt)
	}
	if !strings.Contains(txt, `"node_name":"xiaomi_15s_pro"`) || !strings.Contains(txt, `"expires_in":600`) {
		t.Fatalf("缺字段: %s", txt)
	}

	// 非法 node_id 必须本地拒绝，不打后端
	gotCall = ""
	for _, bad := range []string{"", "abc", "1/../x", "-1", "6033913161170581/../../admin"} {
		txt, isErr = callMCPToolForTest(t, s, "node_issue_claim_token", map[string]any{"node_id": bad})
		if !isErr {
			t.Fatalf("node_id=%q 应被拒绝，got %s", bad, txt)
		}
	}
	if gotCall != "" {
		t.Fatalf("非法入参不应打后端，got %q", gotCall)
	}
}

func TestMCPNodeClaimTokenPassesRebuildKeysAfterConfirm(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	s := NewServer(Config{})

	var calls [][]string
	s.Ops = func(argv []string) (any, error) {
		calls = append(calls, append([]string(nil), argv...))
		return map[string]any{"stdout": "ok"}, nil
	}

	// 未确认：只回预览，不下发任何本机操作
	if txt, isErr := callMCPToolForTest(t, s, "node_claim", map[string]any{
		"token": strings.Repeat("ab", 32),
	}); isErr || !strings.Contains(txt, "confirmation_required") {
		t.Fatalf("未确认时应只回确认预览: isErr=%v txt=%s", isErr, txt)
	}
	for _, c := range calls {
		if len(c) >= 2 && c[0] == "node" && c[1] == "claim" {
			t.Fatalf("未确认时不得执行 claim，got %v", calls)
		}
	}

	// 已确认：token 路径必须带 --rebuild-keys（用户已批准重建密钥）
	if _, isErr := callMCPToolForTest(t, s, "node_claim", map[string]any{
		"token":   strings.Repeat("ab", 32),
		"confirm": true,
	}); isErr {
		t.Fatal("确认后认领不应失败")
	}
	if len(calls) == 0 {
		t.Fatal("确认后应执行 claim")
	}
	var claim []string
	for _, c := range calls {
		if len(c) >= 2 && c[0] == "node" && c[1] == "claim" {
			claim = c
		}
	}
	if claim == nil {
		t.Fatalf("确认后未执行 claim，got %v", calls)
	}
	joined := strings.Join(claim, " ")
	if !strings.Contains(joined, "--token") || !strings.Contains(joined, "--rebuild-keys") {
		t.Fatalf("token 路径认领应带 --rebuild-keys，got %v", claim)
	}
}
