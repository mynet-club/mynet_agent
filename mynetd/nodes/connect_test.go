package nodes

import (
	"errors"
	"strings"
	"testing"
)

func TestSwitchRollsBackOnStartFailure(t *testing.T) {
	home := t.TempDir()
	setTestIdentity(t, home, "u-1", "t-1")

	var execLog []string
	var queryLog []string
	var wantState []bool
	startAttempt := 0

	ops := Operations{
		Query: func(argv []string) (map[string]any, error) {
			cmd := strings.Join(argv, " ")
			queryLog = append(queryLog, cmd)
			if cmd == "config status --json" {
				return map[string]any{
					"initialized": true, "want_running": true, "running": true,
					"mode": "online",
					"active": map[string]any{
						"tenant_id": "t-1",
						"node_id":   "old-node",
						"driver":    "gnb",
					},
				}, nil
			}
			if strings.Contains(cmd, "--node new-node") {
				return map[string]any{"driver": "wireguard"}, nil
			}
			if strings.Contains(cmd, "--node old-node") {
				return map[string]any{"driver": "gnb"}, nil
			}
			return map[string]any{}, nil
		},
		Execute: func(argv []string) (any, error) {
			cmd := strings.Join(argv, " ")
			execLog = append(execLog, cmd)
			if cmd == "service start wireguard" {
				startAttempt++
				return nil, errors.New("wg start failed")
			}
			return map[string]any{"ok": true}, nil
		},
		Want: func(on bool, _ string) {
			wantState = append(wantState, on)
		},
	}

	out := ops.Switch([]string{"config", "use", "online", "--json", "--tenant", "t-1", "--node", "new-node"})
	if out.Stage != "start" {
		t.Fatalf("expected failure stage=start, got %q", out.Stage)
	}
	if !out.Recovered || out.RecoveryError != "" {
		t.Fatalf("expected rollback recovered=true, got recovered=%v err=%q", out.Recovered, out.RecoveryError)
	}
	if startAttempt != 1 {
		t.Fatalf("expected 1 failed start attempt, got %d", startAttempt)
	}
	joinedExec := strings.Join(execLog, " | ")
	for _, must := range []string{"service stop gnb", "service start wireguard", "apply --active", "service start gnb", "apply --auto"} {
		if !strings.Contains(joinedExec, must) {
			t.Fatalf("missing expected exec %q in %q", must, joinedExec)
		}
	}
	if !strings.Contains(strings.Join(queryLog, " | "), "config use online --json --tenant t-1 --node old-node") {
		t.Fatalf("expected rollback config use for old-node, got %v", queryLog)
	}
	if len(wantState) == 0 || !wantState[len(wantState)-1] {
		t.Fatalf("expected final Want(true) after rollback, got %v", wantState)
	}
}

func TestSwitchForbidsCrossAccountRollback(t *testing.T) {
	home := t.TempDir()
	setTestIdentity(t, home, "u-1", "t-1")

	var restartedOld bool
	var lastWant *bool

	ops := Operations{
		Query: func(argv []string) (map[string]any, error) {
			cmd := strings.Join(argv, " ")
			if cmd == "config status --json" {
				return map[string]any{
					"initialized": true, "want_running": true, "running": true,
					"mode": "online",
					"active": map[string]any{
						"tenant_id": "t-1",
						"node_id":   "old-node",
						"driver":    "gnb",
					},
				}, nil
			}
			// Simulate account switch happening mid-flight before failure.
			setTestIdentity(t, home, "u-2", "t-2")
			return nil, errors.New("target node unavailable")
		},
		Execute: func(argv []string) (any, error) {
			if strings.Join(argv, " ") == "service start gnb" {
				restartedOld = true
			}
			return map[string]any{"ok": true}, nil
		},
		Want: func(on bool, _ string) {
			v := on
			lastWant = &v
		},
	}

	out := ops.Switch([]string{"config", "use", "online", "--json", "--tenant", "t-2", "--node", "new-node"})
	if out.Stage != "switch" {
		t.Fatalf("expected stage=switch, got %q", out.Stage)
	}
	if out.Recovered || restartedOld {
		t.Fatalf("cross-account rollback must be forbidden: recovered=%v restartedOld=%v", out.Recovered, restartedOld)
	}
	if !strings.Contains(out.RecoveryError, "跨账号") {
		t.Fatalf("expected cross-account rejection reason, got %q", out.RecoveryError)
	}
	if lastWant == nil || *lastWant {
		t.Fatalf("expected Want(false) when rollback is blocked, got %v", lastWant)
	}
}

func TestSwitchReportsRecoveryFailureWhenOldDriverCannotRestart(t *testing.T) {
	home := t.TempDir()
	setTestIdentity(t, home, "u-1", "t-1")

	var lastWant *bool
	ops := Operations{
		Query: func(argv []string) (map[string]any, error) {
			if strings.Join(argv, " ") == "config status --json" {
				return map[string]any{
					"initialized": true, "want_running": true, "running": true,
					"mode": "online",
					"active": map[string]any{
						"tenant_id": "t-1",
						"node_id":   "old-node",
						"driver":    "gnb",
					},
				}, nil
			}
			return nil, errors.New("bad target")
		},
		Execute: func(argv []string) (any, error) {
			if strings.Join(argv, " ") == "service start gnb" {
				return nil, errors.New("old driver broken")
			}
			return map[string]any{"ok": true}, nil
		},
		Want: func(on bool, _ string) {
			v := on
			lastWant = &v
		},
	}

	out := ops.Switch([]string{"config", "use", "online", "--json", "--tenant", "t-1", "--node", "bad"})
	if out.Recovered {
		t.Fatal("expected recovered=false when old driver restart fails")
	}
	if !strings.Contains(out.RecoveryError, "old driver broken") {
		t.Fatalf("expected recovery error detail, got %q", out.RecoveryError)
	}
	if lastWant == nil || *lastWant {
		t.Fatalf("expected Want(false) on rollback failure, got %v", lastWant)
	}
}

func TestSwitchKeepsNewDriverOnRouteWarningWithoutRollback(t *testing.T) {
	home := t.TempDir()
	setTestIdentity(t, home, "u-1", "t-1")

	var rollbackCalled bool
	ops := Operations{
		Query: func(argv []string) (map[string]any, error) {
			cmd := strings.Join(argv, " ")
			if cmd == "config status --json" {
				return map[string]any{
					"initialized": true, "want_running": true, "running": true,
					"mode": "online",
					"active": map[string]any{
						"tenant_id": "t-1",
						"node_id":   "old-node",
						"driver":    "gnb",
					},
				}, nil
			}
			if strings.Contains(cmd, "old-node") {
				rollbackCalled = true
			}
			return map[string]any{"driver": "wireguard"}, nil
		},
		Execute: func(argv []string) (any, error) {
			if strings.Join(argv, " ") == "apply --auto" {
				return nil, errors.New("route permission denied")
			}
			return map[string]any{"ok": true}, nil
		},
		Want: func(bool, string) {},
	}

	out := ops.Switch([]string{"config", "use", "online", "--json", "--tenant", "t-1", "--node", "new-node"})
	if out.Stage != "routes" {
		t.Fatalf("expected stage=routes, got %q", out.Stage)
	}
	if rollbackCalled || out.Recovered {
		t.Fatal("route warning must keep new driver running without rolling back")
	}
}

func TestRollbackChecksIntentAndRoutes(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	for _, want := range []bool{false, true} {
		started := false
		ops := Operations{Query: func(args []string) (map[string]any, error) {
			if args[1] == "status" {
				return map[string]any{"initialized": true, "mode": "local", "driver": "gnb", "running": true, "want_running": want}, nil
			}
			return nil, errors.New("switch failed")
		}, Execute: func(args []string) (any, error) {
			switch strings.Join(args, " ") {
			case "service start gnb":
				started = true
			case "apply --auto":
				return nil, errors.New("route failure")
			}
			return nil, nil
		}}
		out := ops.Switch([]string{"config", "use", "online"})
		if started != want || out.Recovered || want && !strings.Contains(out.RecoveryError, "route failure") {
			t.Fatalf("want=%v started=%v outcome=%+v", want, started, out)
		}
	}
}
