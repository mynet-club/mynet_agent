package nodes

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"
)

func TestBuildGatewayStatusSeparatesConfigAndGatewayErrors(t *testing.T) {
	st := BuildGatewayStatus(GatewayStatusSnapshot{
		Connected:       false,
		Gateway:         "wss://gw.example/ws",
		LastConnectedAt: "2026-12-24T00:00:00Z",
		GatewayError:    "dial timeout",
		ConfigError:     "apply failed",
	})
	if st["connected"] != false || st["gateway"] != "wss://gw.example/ws" {
		t.Fatalf("unexpected base fields: %#v", st)
	}
	if st["last_error"] != "apply failed" {
		t.Fatalf("expected config_error to take precedence in last_error, got %#v", st["last_error"])
	}
	if st["config_error"] != "apply failed" || st["gateway_error"] != "dial timeout" {
		t.Fatalf("expected explicit config_error and gateway_error, got %#v", st)
	}
	if st["last_connected_at"] != "2026-12-24T00:00:00Z" {
		t.Fatalf("expected last_connected_at preserved, got %#v", st["last_connected_at"])
	}

	ok := BuildGatewayStatus(GatewayStatusSnapshot{
		Connected: true,
		Gateway:   "wss://gw.example/ws",
	})
	if ok["last_error"] != "" {
		t.Fatalf("expected empty last_error when healthy, got %#v", ok["last_error"])
	}
	if _, has := ok["config_error"]; has {
		t.Fatalf("expected no config_error key when empty")
	}
}

func TestDeployWithOptionsImportsKeyBeforeConnect(t *testing.T) {
	var order []string
	ops := Operations{
		Query: func(args []string) (map[string]any, error) {
			if len(args) >= 2 && args[0] == "config" && args[1] == "status" {
				return map[string]any{
					"initialized": true, "want_running": true, "running": true,
					"mode":   "online",
					"active": map[string]any{"tenant_id": "t1", "node_id": "1001", "driver": "gnb"},
				}, nil
			}
			order = append(order, args[0]+":"+args[1]+":"+args[2])
			return map[string]any{"ok": true}, nil
		},
		Execute: func(args []string) (any, error) {
			order = append(order, args[0]+":"+args[1])
			return map[string]any{"ok": true}, nil
		},
		Want: func(on bool, drv string) {},
	}
	raw := []byte(`{"success":true,"data":{"node":{"node_id":"1001"}}}`)
	out := ops.DeployWithOptions(
		raw, "t1", "1001",
		func(argv []string) (map[string]any, error) {
			order = append(order, "setup")
			return map[string]any{"ok": true}, nil
		},
		func() error {
			order = append(order, "import_key")
			return nil
		},
	)
	if out.Stage != "started" {
		t.Fatalf("expected started, got %#v", out)
	}
	if len(order) < 3 || order[0] != "setup" || order[1] != "import_key" {
		t.Fatalf("expected setup -> import_key -> prepare/start, got %v", order)
	}

	// Failed key import stops before Connect.
	calledConnect := false
	ops.Query = func(args []string) (map[string]any, error) {
		if args[1] != "status" {
			calledConnect = true
		}
		return nil, nil
	}
	failOut := ops.DeployWithOptions(
		raw, "t1", "1001",
		func(argv []string) (map[string]any, error) { return map[string]any{}, nil },
		func() error { return errors.New("bad hex") },
	)
	if failOut.Stage != "import_key" || !failOut.Invalid || calledConnect {
		t.Fatalf("expected import_key invalid failure without Connect, got %#v calledConnect=%v", failOut, calledConnect)
	}
}

func TestSetupAndConnectRollsBackPreviousNodeOnFailure(t *testing.T) {
	t.Setenv("MYNET_HOME", filepath.Join(t.TempDir(), "home"))
	var execCalls [][]string
	var queryCalls [][]string
	activeNode := "1001"

	ops := Operations{
		Query: func(args []string) (map[string]any, error) {
			queryCalls = append(queryCalls, append([]string(nil), args...))
			if len(args) >= 2 && args[0] == "config" && args[1] == "status" {
				return map[string]any{
					"initialized": true, "want_running": true, "running": true,
					"mode":   "online",
					"active": map[string]any{"tenant_id": "t1", "node_id": activeNode, "driver": "gnb"},
				}, nil
			}
			if len(args) >= 2 && args[0] == "config" && args[1] == "pull" {
				return nil, errors.New("pull failed")
			}
			return map[string]any{"ok": true}, nil
		},
		Execute: func(args []string) (any, error) {
			execCalls = append(execCalls, append([]string(nil), args...))
			return map[string]any{"ok": true}, nil
		},
		Want: func(on bool, drv string) {},
	}

	out := ops.SetupAndConnect("t1", "2002", "gnb", func(argv []string) (map[string]any, error) {
		activeNode = "2002"
		return map[string]any{"ok": true}, nil
	})
	if out.Stage != "pull" || !out.Recovered || out.RecoveryError != "" {
		t.Fatalf("expected pull failure with successful rollback, got %#v", out)
	}
	wantUse := []string{"config", "use", "online", "--json", "--tenant", "t1", "--node", "1001"}
	foundUse := false
	for _, q := range queryCalls {
		if reflect.DeepEqual(q, wantUse) {
			foundUse = true
			break
		}
	}
	if !foundUse {
		t.Fatalf("expected rollback to restore old node 1001 via %v, queries=%v", wantUse, queryCalls)
	}
	if len(execCalls) < 3 || !reflect.DeepEqual(execCalls[0], []string{"service", "stop", "gnb"}) {
		t.Fatalf("expected old driver stop then rollback start, execCalls=%v", execCalls)
	}
}
