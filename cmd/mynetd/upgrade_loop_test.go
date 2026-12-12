package main

import (
	"context"
	"os"
	"path/filepath"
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
		if p, _ := upgrade.LoadPending(stateDir); p == nil {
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
