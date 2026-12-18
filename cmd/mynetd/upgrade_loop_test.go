package main

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/upgrade" // GUARD-OK 组合根测试：构造自升级引擎替身
	"github.com/mynet-club/mynet_agent/mynetd/localapi"
)

func TestUpgradeManager_StartupWatchdogAndCommit(t *testing.T) {
	confDir := t.TempDir()
	stateDir := t.TempDir()
	binDir := t.TempDir()

	if err := os.WriteFile(filepath.Join(binDir, "mynetd"), []byte("old-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	// 放一个 Windows 遗留的 .old 文件，确认启动时自动清理
	staleOld := filepath.Join(binDir, "mynetd.exe.old")
	_ = os.WriteFile(staleOld, []byte("stale"), 0o644)

	_, err := upgrade.BeginPending(stateDir, upgrade.PendingUpgrade{
		Component:   upgrade.ComponentMynet,
		FromVersion: "v0.5.0",
		ToVersion:   "v0.5.1",
		BinDir:      binDir,
		Files:       []string{"mynetd"},
		DeadlineSec: 90,
		MaxAttempts: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(binDir, "mynetd"), []byte("new-bin"), 0o755)

	mgr := &upgradeManager{
		confDir:     confDir,
		stateDir:    stateDir,
		binDir:      binDir,
		commitGrace: 30 * time.Millisecond,
	}

	rb, _ := mgr.StartupWatchdog()
	if rb {
		t.Fatal("first boot within grace window must not rollback")
	}
	if _, err := os.Stat(staleOld); !os.IsNotExist(err) {
		t.Fatal("expected stale .old binary to be cleaned on startup")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go mgr.Run(ctx)

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		// Removing pending and publishing status are separate filesystem operations.
		if st := mgr.Status(); !st.PendingRollback && st.LastResult == "committed" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if p, _ := upgrade.LoadPending(stateDir); p != nil {
		t.Fatal("expected pending upgrade to be committed after commitGrace")
	}
	st := mgr.Status()
	if st.PendingRollback || st.LastResult != "committed" {
		t.Fatalf("unexpected status after commit: %+v", st)
	}
}

func TestUpgradeManager_ConfigureValidation(t *testing.T) {
	mgr := &upgradeManager{
		confDir:  t.TempDir(),
		stateDir: t.TempDir(),
		binDir:   t.TempDir(),
	}

	ch := "beta"
	mode := "notify"
	win := "02:00-05:00"
	st, err := mgr.Configure(localapi.UpgradeConfigPatch{
		Channel:           &ch,
		Mode:              &mode,
		MaintenanceWindow: &win,
	})
	if err != nil {
		t.Fatalf("Configure valid patch failed: %v", err)
	}
	if st.Channel != "beta" || st.Mode != "notify" || st.MaintenanceWindow != "02:00-05:00" {
		t.Fatalf("unexpected configured status: %+v", st)
	}

	bad := "invalid-channel"
	if _, err := mgr.Configure(localapi.UpgradeConfigPatch{Channel: &bad}); err == nil {
		t.Fatal("expected invalid channel to be rejected")
	}
}

// Wire the real MCP route to the real manager. A stub UpgradeRun misses double locking.
func TestMCPUpgradeHoldsMutationLockOnce(t *testing.T) {
	api := localapi.NewServer(localapi.Config{Listen: "127.0.0.1:0"})
	var calls atomic.Int32
	mgr := &upgradeManager{confDir: t.TempDir(), stateDir: t.TempDir(), tryExclusive: api.TryRunExclusive,
		ops: func(argv []string) (any, error) {
			calls.Add(1)
			if strings.Join(argv, " ") != "update --channel stable --component agent" {
				t.Errorf("unexpected command: %v", argv)
			}
			if api.TryRunExclusive(func() error { return nil }) {
				t.Error("missing mutation lock")
			}
			return map[string]any{"stdout": "agent switch queued: v2"}, nil
		}}
	api.UpgradeRun = mgr.RunNow
	if err := api.Start(); err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	resp, err := http.Post("http://"+api.Addr()+"/mcp", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_upgrade","arguments":{"component":"agent","confirm":true}}}`))
	if err != nil {
		t.Fatal(err)
	}
	preview, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || !strings.Contains(string(preview), "awaiting_confirm") || calls.Load() != 0 {
		t.Fatal("MCP must preview only")
	}
	request := func() string {
		resp, err := http.Post("http://"+api.Addr()+"/api/v1/upgrade/run", "application/json", strings.NewReader(`{"component":"agent"}`))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	api.TryRunExclusive(func() error {
		if body := request(); !strings.Contains(body, "operation_in_progress") && !strings.Contains(body, "已有配置操作正在执行") {
			t.Fatal(body)
		}
		return nil
	})
	if calls.Load() != 0 {
		t.Fatal("busy operation reached CLI")
	}
	if body := request(); !strings.Contains(body, "agent_queued") || calls.Load() != 1 {
		t.Fatal(body)
	}
}

func TestCheckClearsStaleCandidate(t *testing.T) {
	mgr := &upgradeManager{confDir: t.TempDir(), stateDir: t.TempDir()}
	if err := upgrade.SaveStatus(mgr.stateDir, upgrade.StatusRecord{AvailableVersion: "v2"}); err != nil {
		t.Fatal(err)
	}
	mgr.recordExecResult("check", nil, nil)
	if mgr.Status().AvailableVersion != "" {
		t.Fatal("unavailable version still advertised")
	}
}
