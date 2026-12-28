package localapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

func TestMCPActionRegistryCompletenessAndClassification(t *testing.T) {
	defs := mcpToolDefinitions()
	if len(defs) != 51 {
		t.Fatalf("expected 51 MCP tools, got %d", len(defs))
	}

	seenActionIDs := make(map[string]bool, len(mcpActionRegistry))
	for _, act := range mcpActionRegistry {
		if act.SchemaVersion != "1.0.0" || act.ActionVersion != "1.0.0" {
			t.Fatalf("unexpected schema/action version on %s: %+v", act.ActionID, act)
		}
		if seenActionIDs[act.ActionID] {
			t.Fatalf("duplicate action_id in registry: %s", act.ActionID)
		}
		seenActionIDs[act.ActionID] = true
		if act.Access == ActionAccessRead {
			if act.ConfirmationPolicy != ActionConfirmNone || act.RiskLevel != ActionRiskL1 {
				t.Fatalf("read action %s must have confirm=none and risk=L1, got %+v", act.ActionID, act)
			}
		} else if act.ConfirmationPolicy == ActionConfirmNone {
			t.Fatalf("write/hybrid action %s must not have confirm=none", act.ActionID)
		}
	}

	for _, tool := range defs {
		if tool.ActionID == "" || tool.ActionVersion != "1.0.0" || tool.Access == "" || tool.RiskLevel == "" || tool.ConfirmationPolicy == "" {
			t.Fatalf("tool %s missing projected action metadata: %+v", tool.Name, tool)
		}
		if tool.Title == "" {
			t.Fatalf("tool %s missing Chinese title", tool.Name)
		}
		if mcpMutatingTools[tool.Name] {
			if tool.Access != string(ActionAccessWrite) && tool.Access != string(ActionAccessHybrid) {
				t.Fatalf("mutating tool %s misclassified as %q", tool.Name, tool.Access)
			}
			if tool.ConfirmationPolicy == string(ActionConfirmNone) {
				t.Fatalf("mutating tool %s must require confirmation policy", tool.Name)
			}
		} else if tool.Access != string(ActionAccessRead) {
			t.Fatalf("read-only tool %s misclassified as %q", tool.Name, tool.Access)
		}
	}

	// Hybrid tools must expose both read_action_id and write_action_id
	for _, hybrid := range []string{"mynet_manage_exit_domains", "manage_network_monitor"} {
		def, ok := lookupMCPActionByTool(hybrid)
		if !ok {
			t.Fatalf("missing hybrid tool %s", hybrid)
		}
		if def.Access != ActionAccessWrite {
			t.Fatalf("expected write primary access for hybrid tool %s, got %s", hybrid, def.Access)
		}
	}

	if d := MCPToolsDigest(); len(d) != 64 {
		t.Fatalf("expected 64-hex MCP digest, got %q", d)
	}
}

func TestMCPActionRegistryProjectionAndActionsList(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	s := NewServer(Config{})

	// GET /mcp exposes registry metadata
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8096/mcp", nil)
	req.Host = "127.0.0.1:8096"
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /mcp status=%d", rec.Code)
	}
	var meta map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &meta); err != nil {
		t.Fatalf("unmarshal meta: %v", err)
	}
	if meta["action_registry_version"] != mcpActionRegistryVersion {
		t.Fatalf("unexpected action_registry_version: %v", meta["action_registry_version"])
	}
	if int(meta["actions_count"].(float64)) != len(mcpActionRegistry) {
		t.Fatalf("unexpected actions_count: %v", meta["actions_count"])
	}

	// tools/list projects action_id / access / risk_level / hybrid branches
	listRec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/list",
	})
	var listResp struct {
		Result struct {
			Tools []mcpToolDef `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal tools/list: %v", err)
	}
	byName := map[string]mcpToolDef{}
	for _, tool := range listResp.Result.Tools {
		byName[tool.Name] = tool
	}
	if byName["set_local_acceleration"].ActionID != "local.accel.toggle" || byName["set_local_acceleration"].Access != "write" {
		t.Fatalf("unexpected set_local_acceleration projection: %+v", byName["set_local_acceleration"])
	}
	if byName["mynet_manage_exit_domains"].Access != "hybrid" ||
		byName["mynet_manage_exit_domains"].ReadActionID != "local.accel.domains.list" ||
		byName["mynet_manage_exit_domains"].WriteActionID != "local.accel.domains.manage" {
		t.Fatalf("unexpected hybrid projection for mynet_manage_exit_domains: %+v", byName["mynet_manage_exit_domains"])
	}
	if byName["manage_network_monitor"].Access != "hybrid" ||
		byName["manage_network_monitor"].ReadActionID != "network.monitor.get" ||
		byName["manage_network_monitor"].WriteActionID != "network.monitor.configure" {
		t.Fatalf("unexpected hybrid projection for manage_network_monitor: %+v", byName["manage_network_monitor"])
	}

	// actions/list returns versioned registry
	actRec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "actions/list",
	})
	var actResp struct {
		Result struct {
			SchemaVersion   string             `json:"schema_version"`
			RegistryVersion string             `json:"registry_version"`
			Actions         []ActionDefinition `json:"actions"`
		} `json:"result"`
		Error *mcpRPCError `json:"error"`
	}
	if err := json.Unmarshal(actRec.Body.Bytes(), &actResp); err != nil {
		t.Fatalf("unmarshal actions/list: %v", err)
	}
	if actResp.Error != nil || actResp.Result.SchemaVersion != "1.0.0" || actResp.Result.RegistryVersion != mcpActionRegistryVersion {
		t.Fatalf("unexpected actions/list response: %+v", actResp)
	}
	if len(actResp.Result.Actions) != len(mcpActionRegistry) {
		t.Fatalf("expected %d actions, got %d", len(mcpActionRegistry), len(actResp.Result.Actions))
	}
}

func TestMCPActionResolutionLegacyAndCanonicalPaths(t *testing.T) {
	s := NewServer(Config{})
	wireAllowedCloudAccel(t, s)

	var capturedArgv []string
	s.Ops = func(argv []string) (any, error) {
		capturedArgv = append([]string(nil), argv...)
		return map[string]any{"ok": true, "argv": argv}, nil
	}
	savedState := &domain.ProxyIntentState{
		Desktop: &domain.DesktopAccelerationConfig{
			Enabled:       false,
			DNSEnabled:    false,
			DNSSources:    []string{domain.DesktopDNSTenant},
			CustomDomains: []string{"github.com"},
		},
	}
	s.ProxyLoad = func(dir string) (*domain.ProxyIntentState, error) { return savedState, nil }
	s.ProxySave = func(dir string, st *domain.ProxyIntentState) error { savedState = st; return nil }

	// 1. Canonical action_id local.accel.toggle executes real acceleration path
	rec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      10,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "local.accel.toggle",
			"arguments": map[string]any{"enabled": true, "dns_enabled": true},
		},
	})
	approvePreview(t, s, rec)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"isError":true`) {
		t.Fatalf("local.accel.toggle failed: %s", rec.Body.String())
	}
	if !savedState.Desktop.Enabled || !savedState.Desktop.DNSEnabled {
		t.Fatalf("expected acceleration enabled via canonical action_id, got %+v", savedState.Desktop)
	}

	// 2. Hybrid legacy tool mynet_manage_exit_domains: list (read) vs add (write) vs invalid branch
	resList, rErr := resolveMCPAction("mynet_manage_exit_domains", map[string]any{"action": "list"})
	if rErr != nil || resList.ActionID != "local.accel.domains.list" || resList.IsMutating {
		t.Fatalf("expected read resolution for list, got %+v err=%v", resList, rErr)
	}
	resAdd, rErr := resolveMCPAction("mynet_manage_exit_domains", map[string]any{"action": "add", "domain": "example.com"})
	if rErr != nil || resAdd.ActionID != "local.accel.domains.manage" || !resAdd.IsMutating {
		t.Fatalf("expected write resolution for add, got %+v err=%v", resAdd, rErr)
	}
	if _, badErr := resolveMCPAction("mynet_manage_exit_domains", map[string]any{"action": "drop"}); badErr == nil || badErr.Code != "invalid_action_branch" {
		t.Fatalf("expected invalid_action_branch for unknown domain action, got %v", badErr)
	}

	// Canonical local.accel.domains.list and local.accel.domains.manage
	domListRec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      11,
		"method":  "tools/call",
		"params":  map[string]any{"name": "local.accel.domains.list", "arguments": map[string]any{}},
	})
	if strings.Contains(domListRec.Body.String(), `"isError":true`) || !strings.Contains(domListRec.Body.String(), "github.com") {
		t.Fatalf("local.accel.domains.list failed: %s", domListRec.Body.String())
	}
	domAddRec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      12,
		"method":  "tools/call",
		"params":  map[string]any{"name": "local.accel.domains.manage", "arguments": map[string]any{"action": "add", "domain": "openai.com"}},
	})
	approvePreview(t, s, domAddRec)
	if strings.Contains(domAddRec.Body.String(), `"isError":true`) {
		t.Fatalf("local.accel.domains.manage failed: %s", domAddRec.Body.String())
	}
	if len(savedState.Desktop.CustomDomains) != 2 || savedState.Desktop.CustomDomains[1] != "openai.com" {
		t.Fatalf("expected openai.com added, got %+v", savedState.Desktop.CustomDomains)
	}
	if _, badErr := resolveMCPAction("local.accel.domains.manage", map[string]any{"action": "list"}); badErr == nil || badErr.Code != "invalid_action_branch" {
		t.Fatalf("expected invalid_action_branch when calling manage with list, got %v", badErr)
	}

	// 3. Hybrid manage_network_monitor: read vs write branch
	monRead, rErr := resolveMCPAction("manage_network_monitor", map[string]any{})
	if rErr != nil || monRead.ActionID != "network.monitor.get" || monRead.IsMutating {
		t.Fatalf("expected read resolution for monitor get, got %+v err=%v", monRead, rErr)
	}
	monWrite, rErr := resolveMCPAction("manage_network_monitor", map[string]any{"enabled": false, "confirm": true})
	if rErr != nil || monWrite.ActionID != "network.monitor.configure" || !monWrite.IsMutating {
		t.Fatalf("expected write resolution for monitor configure, got %+v err=%v", monWrite, rErr)
	}
	if _, badErr := resolveMCPAction("network.monitor.get", map[string]any{"enabled": true}); badErr == nil || badErr.Code != "invalid_action_branch" {
		t.Fatalf("expected invalid_action_branch for read monitor with enabled, got %v", badErr)
	}

	// 4. Canonical repair action_id maps to run_local_repair
	repRec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      13,
		"method":  "tools/call",
		"params":  map[string]any{"name": "local.repair.refresh_routes", "arguments": map[string]any{}},
	})
	approvePreview(t, s, repRec)
	if strings.Contains(repRec.Body.String(), `"isError":true`) || len(capturedArgv) != 2 || capturedArgv[0] != "config" || capturedArgv[1] != "sync" {
		t.Fatalf("local.repair.refresh_routes failed: argv=%v body=%s", capturedArgv, repRec.Body.String())
	}
}

func TestMCPUnknownAndUnsupportedActionsRejected(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	s := NewServer(Config{})

	for _, tc := range []struct {
		name     string
		wantCode string
	}{
		{"nonexistent_tool", "unknown_action"},
		{"local.unknown.op", "unknown_action"},
		{"cloud.node.delete", "unsupported_action"},
		{"local.accel.domains.batch", "unsupported_action"},
		{"local.remote_monitor.set", "unsupported_action"},
	} {
		rec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
			"jsonrpc": "2.0",
			"id":      20,
			"method":  "tools/call",
			"params":  map[string]any{"name": tc.name, "arguments": map[string]any{}},
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: expected HTTP 200 JSON-RPC error envelope, got %d", tc.name, rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, `"isError":true`) || !strings.Contains(body, `"code":"`+tc.wantCode+`"`) {
			t.Fatalf("%s: expected isError=true code=%s, got %s", tc.name, tc.wantCode, body)
		}
		if out, isErr := s.executeMCPTool(tc.name, map[string]any{}); !isErr {
			t.Fatalf("%s: direct executeMCPTool should fail, got %v", tc.name, out)
		}
	}
}

func TestMCPExistingGuardsPreservedThroughActionRegistry(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	s := NewServer(Config{})
	handler := s.withSecurity(s.mux)

	// 1. Non-loopback Host still rejected with 403
	hostRec := postMCP(t, handler, "evil.invalid:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "actions/list",
	})
	if hostRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback host, got %d", hostRec.Code)
	}

	// 2. local.upgrade.run preserves confirm=true and rejects remote target args
	upgradeRuns := 0
	s.UpgradeRun = func(ch, comp string) (UpgradeStatusResponse, error) {
		upgradeRuns++
		return UpgradeStatusResponse{LastResult: "upgraded"}, nil
	}
	noConfirm := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params":  map[string]any{"name": "local.upgrade.run", "arguments": map[string]any{"component": "gnb"}},
	})
	if !strings.Contains(noConfirm.Body.String(), `"isError":true`) || upgradeRuns != 0 {
		t.Fatalf("local.upgrade.run without confirm must be rejected: runs=%d body=%s", upgradeRuns, noConfirm.Body.String())
	}
	remoteArg := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params":  map[string]any{"name": "local.upgrade.run", "arguments": map[string]any{"confirm": true, "target": "192.168.0.2"}},
	})
	if !strings.Contains(remoteArg.Body.String(), `"isError":true`) || upgradeRuns != 0 {
		t.Fatalf("local.upgrade.run with remote target must be rejected: runs=%d body=%s", upgradeRuns, remoteArg.Body.String())
	}

	// 3. local.share.write rejects path traversal
	shareRec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "tools/call",
		"params":  map[string]any{"name": "local.share.write", "arguments": map[string]any{"path": "../escape.txt", "content": "x"}},
	})
	if !strings.Contains(shareRec.Body.String(), `"isError":true`) {
		t.Fatalf("local.share.write path traversal must be rejected: %s", shareRec.Body.String())
	}

	// 4. Write rate limit applies when invoked via canonical action_id
	savedState := &domain.ProxyIntentState{
		Desktop: &domain.DesktopAccelerationConfig{
			Enabled:    false,
			DNSEnabled: false,
			DNSSources: []string{domain.DesktopDNSTenant},
		},
	}
	s.ProxyLoad = func(dir string) (*domain.ProxyIntentState, error) { return savedState, nil }
	s.ProxySave = func(dir string, st *domain.ProxyIntentState) error { savedState = st; return nil }
	rateLimited := false
	for i := 0; i < mcpMutatePerMin+2; i++ {
		rec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
			"jsonrpc": "2.0",
			"id":      100 + i,
			"method":  "tools/call",
			"params":  map[string]any{"name": "local.accel.toggle", "arguments": map[string]any{"enabled": false}},
		})
		if strings.Contains(rec.Body.String(), `"code":-32029`) {
			rateLimited = true
			break
		}
	}
	if !rateLimited {
		t.Fatalf("expected mcp:mutate rate limit to trigger on canonical action_id local.accel.toggle")
	}
}

func TestMonitorBranchRejectsNonBoolean(t *testing.T) {
	for _, name := range []string{"manage_network_monitor", "network.monitor.configure"} {
		for _, enabled := range []any{"false", 0, nil} {
			if _, err := resolveMCPAction(name, map[string]any{"enabled": enabled}); err == nil {
				t.Fatalf("%s accepted %v", name, enabled)
			}
		}
	}
}
