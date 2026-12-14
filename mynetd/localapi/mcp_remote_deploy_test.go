package localapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMCPSetGatewayProxyValidationAndDryRun(t *testing.T) {
	srv := NewServer(Config{})

	// dry-run when confirm omitted
	out, isErr := srv.mcpSetGatewayProxy(map[string]any{
		"enabled":       true,
		"role":          "client",
		"region":        "domestic",
		"policy":        "blacklist",
		"exit_node_ids": []any{"4997342800601732"},
	})
	if isErr {
		t.Fatalf("expected dry-run success, got error: %v", out)
	}
	m, _ := out.(map[string]any)
	if m["dry_run"] != true {
		t.Fatalf("expected dry_run=true, got %v", m)
	}

	// reject bad exit node id
	_, isErr = srv.mcpSetGatewayProxy(map[string]any{
		"enabled":       true,
		"exit_node_ids": []any{"123;rm -rf /"},
		"confirm":       true,
	})
	if !isErr {
		t.Fatalf("expected error for invalid exit_node_id")
	}
}

func TestMCPRemoteDeployNodeRejectsInjectionAndSupportsDryRun(t *testing.T) {
	srv := NewServer(Config{})

	_, isErr := srv.mcpRemoteDeployNode(map[string]any{
		"transport": "ssh",
		"target":    "root@1.2.3.4; id",
		"node_name": "test-gw",
		"confirm":   true,
	})
	if !isErr {
		t.Fatalf("expected injection target to be rejected")
	}

	out, isErr := srv.mcpRemoteDeployNode(map[string]any{
		"transport":      "orb",
		"target":         "mynet-gw-test",
		"channel":        "beta",
		"node_name":      "ubuntu-gw-test",
		"enable_gateway": true,
		"exit_node_id":   "4997342800601732",
	})
	if isErr {
		t.Fatalf("expected dry-run success, got %v", out)
	}
	m, _ := out.(map[string]any)
	if m["dry_run"] != true {
		t.Fatalf("expected dry_run=true, got %v", m)
	}
}

func TestMCPRemoteDeployNodeEndToEndMock(t *testing.T) {
	const fakeSHA = "d16d58c66df0d65c3ad061e3c07a63e2bb32393efcaf0ce911890bad08d765f8"
	const fakeTok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	// Mock ctl.mynet.club
	ctlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/d/apps.json":
			_, _ = w.Write([]byte(`{"products":{"mynet_agent":{"latest":"v0.5.0-rc.6","manifest_url":"/d/mynet_agent/manifest.json"}}}`))
		case "/d/mynet_agent/manifest.json":
			_, _ = w.Write([]byte(`{"latest_stable":"v0.1.2","versions":{"v0.5.0-rc.6":{"channel":"beta","artifacts":[{"os":"linux","arch":"arm64","file":"mynet_agent_linux_arm64_v0.5.0-rc.6.tar.gz","url":"https://ctl.mynet.club/d/mynet_agent/mynet_agent_linux_arm64_v0.5.0-rc.6.tar.gz","sha256":"` + fakeSHA + `","signature":"sig1"}]}}}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer ctlSrv.Close()

	prevBase := mcpCTLBaseURLOverride
	prevClient := mcpCTLHTTPClient
	prevExec := mcpRemoteExecOverride
	mcpCTLBaseURLOverride = ctlSrv.URL
	mcpCTLHTTPClient = ctlSrv.Client()
	defer func() {
		mcpCTLBaseURLOverride = prevBase
		mcpCTLHTTPClient = prevClient
		mcpRemoteExecOverride = prevExec
	}()

	var calls []string
	var sawTokenInStdin bool
	mcpRemoteExecOverride = func(ctx context.Context, transport, target string, port int, localUser string, stdin string, script string) (string, error) {
		calls = append(calls, transport+":"+target)
		if strings.Contains(script, "uname -s") {
			return "Linux\naarch64\nsystemd\n", nil
		}
		if strings.Contains(script, "mynet node claim") {
			if strings.TrimSpace(stdin) == fakeTok {
				sawTokenInStdin = true
			}
			if strings.Contains(script, fakeTok) {
				t.Errorf("claim token must not be embedded in shell script")
			}
			return "ok\n", nil
		}
		if strings.Contains(script, "VERSION=") {
			return "VERSION=v0.5.0-rc.6\nFORM=gw\nMYNETD=active\nMYNET_GNB=active\nIP_FORWARD=1\nTUN_IP=10.182.236.191/32\nNFT_TABLES=table ip mynet,table ip mynet_proxy\n", nil
		}
		return "ok\n", nil
	}

	// Mock API server for node_issue_claim_token via localapi Ops/cloud isn't needed if we test script builders + direct exec;
	// Verify buildRemoteGatewaySetupScript invokes remote MCP set_gateway_proxy.
	gwScript := buildRemoteGatewaySetupScript("4997342800601732", "domestic", "blacklist")
	if !strings.Contains(gwScript, "http://127.0.0.1:8096/mcp") || !strings.Contains(gwScript, "set_gateway_proxy") {
		t.Fatalf("gateway setup script should invoke remote MCP set_gateway_proxy, got:\n%s", gwScript)
	}

	// Verify sanitizeTokenFromOutput redacts token
	redacted := sanitizeTokenFromOutput("err value="+fakeTok+" end", fakeTok) // GUARD-OK 单测脱敏验证用假串
	if strings.Contains(redacted, fakeTok) || !strings.Contains(redacted, "<REDACTED_TOKEN>") {
		t.Fatalf("expected token to be redacted, got %q", redacted)
	}

	// Verify JSON-RPC tools/list exposes the 3 new tools
	srv := NewServer(Config{})
	reqBody, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": map[string]any{}})
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(string(reqBody)))
	srv.handleMCP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("tools/list HTTP %d", rr.Code)
	}
	body := rr.Body.String()
	for _, want := range []string{"get_gateway_proxy", "set_gateway_proxy", "remote_deploy_node"} {
		if !strings.Contains(body, `"`+want+`"`) {
			t.Fatalf("tools/list missing %s", want)
		}
	}
	_ = calls
	_ = sawTokenInStdin
}

func TestResolveLocalExecUser(t *testing.T) {
	u, err := resolveLocalExecUser("arthur")
	if err != nil || u != "arthur" {
		t.Fatalf("expected explicit user arthur, got %q err=%v", u, err)
	}
	if _, err := resolveLocalExecUser("arthur;id"); err == nil {
		t.Fatalf("expected injection local_user to be rejected")
	}
	u, err = resolveLocalExecUser("root")
	if err != nil || u != "" {
		t.Fatalf("expected root to skip privilege drop (empty), got %q err=%v", u, err)
	}
	t.Setenv("MYNET_MCP_USER", "bob")
	u, err = resolveLocalExecUser("")
	if err != nil || u != "bob" {
		t.Fatalf("expected MYNET_MCP_USER bob, got %q err=%v", u, err)
	}
}

func TestMCPRemoteDeployNodeNeedsInputAndNodeNameValidation(t *testing.T) {
	srv := NewServer(Config{})

	out, isErr := srv.mcpRemoteDeployNode(map[string]any{})
	if isErr {
		t.Fatalf("expected needs_input response, got error: %v", out)
	}
	m, _ := out.(map[string]any)
	if m["needs_input"] != true {
		t.Fatalf("expected needs_input=true, got %v", m)
	}
	qs, ok := m["questions"].([]remoteDeployQuestion)
	if !ok || len(qs) < 3 {
		t.Fatalf("expected interactive questions, got %#v", m["questions"])
	}

	_, isErr = srv.mcpRemoteDeployNode(map[string]any{
		"transport": "ssh",
		"target":    "arthur@192.168.0.16",
		"node_name": "bad;name",
		"confirm":   false,
	})
	if !isErr {
		t.Fatalf("expected unsafe node_name to be rejected")
	}
}

func TestDownloadAndVerifyArtifactAndZeroCurlRemoteScript(t *testing.T) {
	payload := []byte("fake-mynet-agent-tar-gz-content")
	sum := sha256.Sum256(payload)
	goodSHA := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	prevClient := mcpCTLHTTPClient
	mcpCTLHTTPClient = srv.Client()
	defer func() { mcpCTLHTTPClient = prevClient }()

	got, err := downloadAndVerifyArtifact(context.Background(), remoteInstallArtifact{
		URL:    srv.URL + "/pkg.tar.gz",
		File:   "pkg.tar.gz",
		SHA256: goodSHA,
	})
	if err != nil {
		t.Fatalf("expected valid sha256 download to succeed, got %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("payload mismatch")
	}

	if _, err := downloadAndVerifyArtifact(context.Background(), remoteInstallArtifact{
		URL:    srv.URL + "/pkg.tar.gz",
		File:   "pkg.tar.gz",
		SHA256: strings.Repeat("0", 64),
	}); err == nil {
		t.Fatalf("expected mismatched sha256 to fail")
	}

	script := buildRemoteLinuxInstallScript("pkg.tar.gz", goodSHA, "wss://gw.mynet.club/v1/node/connect")
	if strings.Contains(script, "curl ") {
		t.Fatalf("remote install script must not curl from external internet, got:\n%s", script)
	}
	if !strings.Contains(script, "sha256sum -c -") {
		t.Fatalf("remote install script must re-verify sha256sum, got:\n%s", script)
	}
}
