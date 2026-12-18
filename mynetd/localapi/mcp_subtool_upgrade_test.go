package localapi

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestMCPCheckUpgradePartial502ReturnsStructuredData(t *testing.T) {
	srv := NewServer(Config{})
	srv.UpgradeCheckComponent = func(comp string) (UpgradeStatusResponse, error) {
		return UpgradeStatusResponse{
			CurrentVersion: "v0.5.0-rc.13",
			AgentProduct:   "mynet-lite",
			LastResult:     "check_error",
			LastError:      "gnb: GET manifest returned 500; utc: GET manifest returned 500",
			ComponentStates: map[string]UpgradeComponentStatus{
				"mynet": {Component: "mynet", Product: "mynet-lite", State: "up_to_date", CurrentVersion: "v0.5.0-rc.13"},
				"gnb":   {Component: "gnb", Product: "gnb", State: "source_error", Error: "500 Server Error"},
				"utc":   {Component: "utc", Product: "utc", State: "source_error", Error: "500 Server Error"},
			},
		}, errors.New("exit status 1")
	}

	out, isErr := srv.executeMCPTool("check_upgrade", map[string]any{"component": "all"})
	if isErr {
		t.Fatalf("expected structured partial result instead of opaque error, got %#v", out)
	}
	m, ok := out.(map[string]any)
	if !ok {
		t.Fatalf("expected map response, got %T", out)
	}
	if _, has := m["partial_error"]; !has {
		t.Fatalf("expected partial_error field, got %#v", m)
	}
	states, ok := m["component_states"].(map[string]any)
	if !ok || len(states) != 3 {
		t.Fatalf("expected 3 component_states, got %#v", m["component_states"])
	}
}

func TestMCPSubtoolComponentsAllowedAndDesktopRejected(t *testing.T) {
	var seen []string
	srv := NewServer(Config{})
	srv.UpgradeCheckComponent = func(comp string) (UpgradeStatusResponse, error) {
		seen = append(seen, comp)
		return UpgradeStatusResponse{CurrentVersion: "v0.5.0-rc.13", LastResult: "up_to_date"}, nil
	}

	for _, comp := range []string{"align", "gnb", "utc", "tray", "tips_kb"} {
		if _, isErr := srv.executeMCPTool("check_upgrade", map[string]any{"component": comp}); isErr {
			t.Fatalf("component %q should be allowed", comp)
		}
	}
	if len(seen) != 5 {
		t.Fatalf("expected 5 calls, got %v", seen)
	}
	for _, bad := range []string{"desktop", "", "kernel"} {
		if _, isErr := srv.executeMCPTool("check_upgrade", map[string]any{"component": bad}); !isErr {
			t.Fatalf("component %q should be rejected", bad)
		}
	}
}

func TestMCPRemoteUpgradeSubtoolGNBAndAlign(t *testing.T) {
	origExec := mcpRemoteExecOverride
	defer func() { mcpRemoteExecOverride = origExec }()

	var cmds []string
	mcpRemoteExecOverride = func(ctx context.Context, method, target string, port int, password, stdin, script string) (string, error) {
		cmds = append(cmds, script)
		switch {
		case strings.Contains(script, "--check --component gnb"):
			return "update available: gnb 0.0.0 -> v1.6.9-owrt25.12\n__MYNET_RC=10\n", nil
		case strings.Contains(script, "--component gnb"):
			return "upgraded gnb -> v1.6.9-owrt25.12\n", nil
		case strings.Contains(script, "--check --component align"):
			return "gnb: 已对齐主应用清单\n__MYNET_RC=0\n", nil
		case strings.Contains(script, "mynet update --status"):
			return `{"last_result":"installed","components":{"gnb":"v1.6.9-owrt25.12"}}`, nil
		default:
			return "", errors.New("unexpected script: " + script)
		}
	}

	srv := NewServer(Config{})
	owner := "test-owner"

	// 1. remote_upgrade(component=gnb) preview
	previewOut, isErr := networkExecutorForTest(srv, "remote_upgrade", map[string]any{
		"_owner":    owner,
		"target":    "root@192.168.100.1",
		"component": "gnb",
		"channel":   "stable",
	})
	if isErr {
		t.Fatalf("preview failed: %#v", previewOut)
	}
	pm := previewOut.(netArgs)
	if pm["dry_run"] != true || pm["component"] != "gnb" {
		t.Fatalf("unexpected preview: %#v", pm)
	}
	opID, _ := pm["operation_id"].(string)
	if opID == "" {
		t.Fatalf("missing operation_id")
	}

	// 2. remote_upgrade(confirm=true) apply
	applyOut, isErr := networkExecutorForTest(srv, "remote_upgrade", map[string]any{
		"_owner":       owner,
		"operation_id": opID,
		"confirm":      true,
	})
	if isErr {
		t.Fatalf("apply failed: %#v", applyOut)
	}
	am := applyOut.(netArgs)
	if am["state"] != "verified" || am["completed"] != true {
		t.Fatalf("unexpected apply result: %#v", am)
	}

	// 3. verify_operation
	verOut, isErr := srv.executeMCPTool("verify_operation", map[string]any{
		"_owner":       owner,
		"operation_id": opID,
	})
	if isErr {
		t.Fatalf("verify failed: %#v", verOut)
	}
	raw, _ := json.Marshal(verOut)
	if !strings.Contains(string(raw), "v1.6.9-owrt25.12") {
		t.Fatalf("verify output missing version: %s", string(raw))
	}

	// 4. remote_upgrade(component=align) already aligned -> state=current
	alignOut, isErr := networkExecutorForTest(srv, "remote_upgrade", map[string]any{
		"_owner":    owner,
		"target":    "root@192.168.100.1",
		"component": "align",
	})
	if isErr {
		t.Fatalf("align preview failed: %#v", alignOut)
	}
	if alignOut.(netArgs)["state"] != "current" {
		t.Fatalf("expected state=current for aligned remote, got %#v", alignOut)
	}
}
