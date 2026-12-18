package localapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

func postMCP(t *testing.T, handler http.Handler, host string, payload any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8096/mcp", bytes.NewReader(raw))
	req.Host = host
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestMCPMetadataInitializeAndListTools(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	s := NewServer(Config{})

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8096/mcp", nil)
	req.Host = "127.0.0.1:8096"
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /mcp status=%d body=%s", rec.Code, rec.Body.String())
	}
	var meta map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &meta); err != nil {
		t.Fatalf("unmarshal meta: %v", err)
	}
	if meta["name"] != "mynet-local-mcp" || meta["protocolVersion"] != mcpProtocolVersion {
		t.Fatalf("unexpected meta: %+v", meta)
	}
	if int(meta["tools_count"].(float64)) != len(mcpToolDefinitions()) {
		t.Fatalf("expected registered tools, got %v", meta["tools_count"])
	}

	initRec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": mcpProtocolVersion},
	})
	if initRec.Code != http.StatusOK {
		t.Fatalf("initialize status=%d", initRec.Code)
	}
	var initResp mcpRPCResponse
	if err := json.Unmarshal(initRec.Body.Bytes(), &initResp); err != nil {
		t.Fatalf("unmarshal init: %v", err)
	}
	if initResp.Error != nil {
		t.Fatalf("initialize returned error: %+v", initResp.Error)
	}

	notifRec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	})
	if notifRec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for notification, got %d", notifRec.Code)
	}

	listRec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/list",
	})
	var listResp struct {
		Result struct {
			Tools []mcpToolDef `json:"tools"`
		} `json:"result"`
		Error *mcpRPCError `json:"error"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal tools/list: %v", err)
	}
	if listResp.Error != nil || len(listResp.Result.Tools) != len(mcpToolDefinitions()) {
		t.Fatalf("expected registered tools, err=%+v len=%d", listResp.Error, len(listResp.Result.Tools))
	}
}

func TestMCPGetWithSSEAcceptIsMethodNotAllowed(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	s := NewServer(Config{})

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8096/mcp", nil)
	req.Host = "127.0.0.1:8096"
	req.Header.Set("Accept", "application/json, text/event-stream")
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /mcp with SSE accept status=%d body=%s，期望 405（回 200 会让 MCP 客户端每秒重连）",
			rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Allow"); got != http.MethodPost {
		t.Fatalf("Allow header=%q，期望 POST", got)
	}
}

func TestMCPToolCallsAndSanitization(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	s := NewServer(Config{})

	var capturedArgv []string
	s.Ops = func(argv []string) (any, error) {
		capturedArgv = append([]string(nil), argv...)
		return map[string]any{"ok": true, "argv": argv}, nil
	}
	s.UTCRelayStatus = func() UTCRelayLocalStatus {
		return UTCRelayLocalStatus{
			Enabled:    true,
			Running:    true,
			ListenPort: 19447,
			SPKISha256: "redacted-fingerprint-value",
		}
	}

	savedState := &domain.ProxyIntentState{
		Desktop: &domain.DesktopAccelerationConfig{
			Enabled:       true,
			DNSEnabled:    true,
			DNSSources:    []string{domain.DesktopDNSTenant},
			CustomDomains: []string{"github.com"},
		},
	}
	s.ProxyLoad = func(dir string) (*domain.ProxyIntentState, error) {
		return savedState, nil
	}
	s.ProxySave = func(dir string, st *domain.ProxyIntentState) error {
		savedState = st
		return nil
	}

	rec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      10,
		"method":  "tools/call",
		"params":  map[string]any{"name": "get_local_utc_relay_status", "arguments": map[string]any{}},
	})
	if strings.Contains(rec.Body.String(), "redacted-fingerprint-value") || strings.Contains(rec.Body.String(), "spki_sha256") {
		t.Fatalf("spki_sha256 leaked in MCP response: %s", rec.Body.String())
	}

	repairRec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      11,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "run_local_repair",
			"arguments": map[string]any{"action_id": "refresh-routes"},
		},
	})
	approvePreview(t, s, repairRec)
	if repairRec.Code != http.StatusOK || len(capturedArgv) != 2 || capturedArgv[0] != "config" || capturedArgv[1] != "sync" {
		t.Fatalf("unexpected repair dispatch: code=%d argv=%v body=%s", repairRec.Code, capturedArgv, repairRec.Body.String())
	}

	badRepairRec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      12,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "run_local_repair",
			"arguments": map[string]any{"action_id": "unsupported-action"},
		},
	})
	if !strings.Contains(badRepairRec.Body.String(), `"isError":true`) {
		t.Fatalf("expected isError=true for invalid repair action: %s", badRepairRec.Body.String())
	}

	addRec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      13,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "mynet_manage_exit_domains",
			"arguments": map[string]any{"action": "add", "domain": "YouTube.com."},
		},
	})
	approvePreview(t, s, addRec)
	if addRec.Code != http.StatusOK || strings.Contains(addRec.Body.String(), `"isError":true`) {
		t.Fatalf("add domain failed: %s", addRec.Body.String())
	}
	if savedState.Desktop == nil || len(savedState.Desktop.CustomDomains) != 2 || savedState.Desktop.CustomDomains[1] != "youtube.com" {
		t.Fatalf("expected youtube.com saved, got %+v", savedState.Desktop)
	}

	rmRec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      14,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "mynet_manage_exit_domains",
			"arguments": map[string]any{"action": "remove", "domain": "github.com"},
		},
	})
	approvePreview(t, s, rmRec)
	if rmRec.Code != http.StatusOK || strings.Contains(rmRec.Body.String(), `"isError":true`) {
		t.Fatalf("remove domain failed: %s", rmRec.Body.String())
	}
	if len(savedState.Desktop.CustomDomains) != 1 || savedState.Desktop.CustomDomains[0] != "youtube.com" {
		t.Fatalf("expected only youtube.com remaining, got %+v", savedState.Desktop)
	}
}

func TestMCPSecurityRejectsNonLoopbackHost(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	s := NewServer(Config{})
	handler := s.withSecurity(s.mux)

	rec := postMCP(t, handler, "remote.invalid:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "ping",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback host, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestMCPUpgradeTools(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	s := NewServer(Config{})
	cur := UpgradeStatusResponse{
		Enabled:        true,
		Channel:        "stable",
		Mode:           "notify",
		CurrentVersion: "v0.4.0",
		LastResult:     "up_to_date",
	}
	var ranChannel, ranComponent string
	s.UpgradeStatus = func() UpgradeStatusResponse { return cur }
	s.UpgradeCheck = func() (UpgradeStatusResponse, error) {
		cur.AvailableVersion = "v0.5.0-rc.1"
		cur.LastResult = "update_available"
		return cur, nil
	}
	s.UpgradeConfigure = func(patch UpgradeConfigPatch) (UpgradeStatusResponse, error) {
		if patch.Channel != nil {
			cur.Channel = *patch.Channel
		}
		if patch.Mode != nil {
			cur.Mode = *patch.Mode
		}
		return cur, nil
	}
	s.UpgradeRun = func(ch, comp string) (UpgradeStatusResponse, error) {
		ranChannel = ch
		ranComponent = comp
		cur.LastResult = "upgraded"
		return cur, nil
	}

	// 1. tools/list contains all 4 upgrade tools
	listRec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/list",
	})
	for _, want := range []string{"get_upgrade_status", "check_upgrade", "set_upgrade_config", "run_upgrade"} {
		if !strings.Contains(listRec.Body.String(), want) {
			t.Fatalf("tools/list missing %s: %s", want, listRec.Body.String())
		}
	}

	// 2. get_upgrade_status
	statusRec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params":  map[string]any{"name": "get_upgrade_status", "arguments": map[string]any{}},
	})
	if statusRec.Code != http.StatusOK || !strings.Contains(statusRec.Body.String(), "v0.4.0") {
		t.Fatalf("get_upgrade_status failed: %s", statusRec.Body.String())
	}

	// 3. check_upgrade
	checkRec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params":  map[string]any{"name": "check_upgrade", "arguments": map[string]any{}},
	})
	if checkRec.Code != http.StatusOK || !strings.Contains(checkRec.Body.String(), "v0.5.0-rc.1") {
		t.Fatalf("check_upgrade failed: %s", checkRec.Body.String())
	}

	// 4. set_upgrade_config
	cfgRec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "tools/call",
		"params":  map[string]any{"name": "set_upgrade_config", "arguments": map[string]any{"channel": "beta", "mode": "manual"}},
	})
	approvePreview(t, s, cfgRec)
	if cfgRec.Code != http.StatusOK || cur.Channel != "beta" || cur.Mode != "manual" {
		t.Fatalf("set_upgrade_config failed: ch=%s mode=%s body=%s", cur.Channel, cur.Mode, cfgRec.Body.String())
	}

	// 5. run_upgrade without confirm=true must be rejected
	denyRec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      5,
		"method":  "tools/call",
		"params":  map[string]any{"name": "run_upgrade", "arguments": map[string]any{"channel": "beta"}},
	})
	if !strings.Contains(denyRec.Body.String(), `"isError":true`) || ranChannel != "" {
		t.Fatalf("run_upgrade without confirm should be rejected: ran=%q body=%s", ranChannel, denyRec.Body.String())
	}

	// 6. run_upgrade with confirm=true requires approval
	runRec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      6,
		"method":  "tools/call",
		"params":  map[string]any{"name": "run_upgrade", "arguments": map[string]any{"confirm": true, "channel": "beta", "component": "mynet"}},
	})
	approvePreview(t, s, runRec)
	if runRec.Code != http.StatusOK || strings.Contains(runRec.Body.String(), `"isError":true`) || ranChannel != "beta" || ranComponent != "mynet" {
		t.Fatalf("run_upgrade failed: ch=%q comp=%q body=%s", ranChannel, ranComponent, runRec.Body.String())
	}
}

func TestMCPUpgradeScopeAndReceipt(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	s := NewServer(Config{})
	checked := ""
	s.UpgradeCheckComponent = func(c string) (UpgradeStatusResponse, error) { checked = c; return UpgradeStatusResponse{}, nil }
	runs := 0
	s.UpgradeRun = func(ch, c string) (UpgradeStatusResponse, error) {
		runs++
		return UpgradeStatusResponse{LastResult: "agent_queued"}, nil
	}
	for _, key := range []string{"target", "host", "node_id", "address"} {
		if _, bad := s.executeMCPTool("run_upgrade", map[string]any{key: "192.168.0.2", "confirm": true}); !bad {
			t.Fatalf("remote target accepted via %s", key)
		}
	}
	for _, arg := range []any{"desktop", "", false, "utc&component=all"} {
		for _, name := range []string{"check_upgrade", "run_upgrade"} {
			if _, bad := s.executeMCPTool(name, map[string]any{"component": arg, "confirm": true}); !bad {
				t.Fatalf("accepted %v", arg)
			}
		}
	}
	if runs != 0 || checked != "" {
		t.Fatal("unexpected call")
	}
	if _, bad := s.executeMCPTool("check_upgrade", map[string]any{"component": "utc"}); bad || checked != "utc" {
		t.Fatal(checked)
	}
	result, bad := approvedTool(t, s, "run_upgrade", map[string]any{"component": "agent", "confirm": true})
	r := result.(map[string]any)
	if bad || runs != 1 || r["completed"] != false || r["queued"] != true || r["next_tool"] != "get_upgrade_status" {
		t.Fatal(result)
	}
}

func TestHealthSummaryBudget(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{"summary": map[string]int{"offline": 2}, "nodes": strings.Repeat("节点", 5000), "audited_count": 20})
	got := compactHealthResult(string(raw), 8000)
	var data struct {
		Summary   map[string]int
		Truncated bool `json:"details_truncated"`
	}
	if len(got) > 8000 || json.Unmarshal([]byte(got), &data) != nil || data.Summary["offline"] != 2 || !data.Truncated {
		t.Fatal("expected intact health summary")
	}
}
