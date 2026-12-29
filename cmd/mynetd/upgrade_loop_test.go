package main

import (
	"context"
	"crypto/sha256"
	"fmt"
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

func TestUpgradeManager_StatusPopulatesV2PackagesAndBundleVersion(t *testing.T) {
	v2Root := t.TempDir()
	genDir := filepath.Join(v2Root, "generations")
	if err := os.MkdirAll(genDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v2Root, "active"), []byte("gen-rc16\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	genJSON := `{
		"id": "gen-rc16",
		"packages": {
			"mynet-agent": {"version": "0.5.0-rc.16", "build_id": "agent-1"},
			"mynet-gui": {"version": "0.5.0-rc.15", "build_id": "gui-1"},
			"gnb": {"version": "1.6.9", "build_id": "gnb-1"},
			"utc-client": {"version": "1.3.0-rc.16", "build_id": "utc-1"},
			"mynet-updater": {"version": "1.1.1", "build_id": "upd-1"}
		}
	}`
	if err := os.WriteFile(filepath.Join(genDir, "gen-rc16.json"), []byte(genJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := upgrade.SaveInstallReceiptV2(v2Root, upgrade.InstallReceiptV2{
		Schema:           2,
		Edition:          "mynet",
		InstallMode:      "macos-pkg",
		Owner:            "mynet-updater",
		Generation:       "gen-rc16",
		NativeVersion:    "v0.5.0-rc.14",
		EffectiveVersion: "0.5.0-rc.16",
	}); err != nil {
		t.Fatal(err)
	}

	mgr := &upgradeManager{
		confDir:   t.TempDir(),
		stateDir:  t.TempDir(),
		binDir:    t.TempDir(),
		prefixDir: t.TempDir(),
		v2Root:    v2Root,
		clientHello: &upgrade.ClientHello{
			ClientType:     "desktop",
			DesktopVersion: "0.5.0-rc.15",
		},
	}
	st := mgr.Status()
	if st.InstalledProductVersion != "0.5.0-rc.16" {
		t.Fatalf("InstalledProductVersion = %q, want 0.5.0-rc.16", st.InstalledProductVersion)
	}
	if st.InstallMode != "macos-pkg" {
		t.Fatalf("InstallMode = %q, want macos-pkg", st.InstallMode)
	}
	if !st.ManifestLoaded || !st.ManifestAligned {
		t.Fatalf("expected ManifestLoaded && ManifestAligned, got loaded=%v aligned=%v", st.ManifestLoaded, st.ManifestAligned)
	}
	want := []struct {
		name string
		ver  string
	}{
		{"desktop_shell", "0.5.0-rc.15"},
		{"agent", "0.5.0-rc.16"},
		{"embedded_gui", "0.5.0-rc.15"},
		{"gnb", "1.6.9"},
		{"utc", "1.3.0-rc.16"},
		{"updater", "1.1.1"},
	}
	if len(st.ManifestComponents) != len(want) {
		t.Fatalf("ManifestComponents count = %d, want %d: %+v", len(st.ManifestComponents), len(want), st.ManifestComponents)
	}
	for i, w := range want {
		got := st.ManifestComponents[i]
		if got.Name != w.name || got.ActualVersion != w.ver || !got.Aligned || !got.Required {
			t.Fatalf("ManifestComponents[%d] = %+v, want name=%s ver=%s aligned=true required=true", i, got, w.name, w.ver)
		}
	}
	mgr.clientHello = nil
	rows := mgr.Status().ManifestComponents
	if len(rows) != len(want) || rows[0].Name != "desktop_shell" || rows[0].ActualVersion != "0.5.0-rc.14" {
		t.Fatalf("after daemon restart: %+v", rows)
	}
	for _, edition := range []string{"mynet", "mynet-lite"} {
		if err := upgrade.SaveInstallReceiptV2(v2Root, upgrade.InstallReceiptV2{
			Edition: edition, InstallMode: "native-v2", Owner: "native-installer", Generation: "gen-rc16",
		}); err != nil {
			t.Fatal(err)
		}
		if got := mgr.Status().AgentProduct; got != edition {
			t.Fatalf("native product %q, want %q", got, edition)
		}
	}
	for _, edition := range []string{"mynet-lite", "mynet-cli"} {
		if err := upgrade.SaveInstallReceiptV2(v2Root, upgrade.InstallReceiptV2{
			Edition: edition, NativeVersion: "v0.5.0-rc.16", InstallMode: "native-v2", Owner: "native-installer",
		}); err != nil {
			t.Fatal(err)
		}
		if rows := mgr.Status().ManifestComponents; len(rows) != len(want)-1 || rows[0].Name != "agent" {
			t.Fatalf("%s unexpectedly includes desktop: %+v", edition, rows)
		}
	}
}

func TestBundledXferVersion(t *testing.T) {
	pub, seed, _, err := upgrade.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	keys := upgrade.TrustedReleasePublicKeys
	upgrade.TrustedReleasePublicKeys = []string{pub}
	defer func() { upgrade.TrustedReleasePublicKeys = keys }()
	root := t.TempDir()
	dir := upgrade.ReleaseDirV2(root, "mynet-agent", "agent-test")
	if err = os.MkdirAll(filepath.Join(dir, "bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "bin", "mynetd"), []byte("test"), 0755); err != nil {
		t.Fatal(err)
	}
	spec := upgrade.PackageBuildSpecV2{Package: "mynet-agent", Version: "0.5.0-rc.24", BuildID: "agent-test", GitCommit: strings.Repeat("a", 40), Target: upgrade.HostTargetV2(), Sources: map[string]string{"mynet_gui": strings.Repeat("b", 40), "mynet_xfer": strings.Repeat("c", 40)}, Provides: map[string]upgrade.ProvidedInterfaceV2{"xfer": {Version: "0.2.0"}}, Install: upgrade.InstallDirectiveV2{MinUpdaterVersion: "1.0.0", Restart: []string{}}}
	_, raw, err := upgrade.GeneratePackageManifestV2(dir, spec)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := upgrade.SignPackageManifestV2(seed, raw)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, upgrade.PackageManifestFilenameV2)
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path+".sig", []byte(sig), 0600); err != nil {
		t.Fatal(err)
	}
	rel := upgrade.ReleaseV2{BuildID: spec.BuildID, Version: spec.Version, ManifestSHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}
	if got := bundledXferVersion(root, rel); got != "0.2.0" {
		t.Fatalf("got %q", got)
	}
	if err = os.WriteFile(path+".sig", []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := bundledXferVersion(root, rel); got != "" {
		t.Fatal("untrusted version", got)
	}
}
