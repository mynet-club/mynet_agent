package mynet

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/config"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

func TestSyncGnbProxyConfIfChanged(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	confDir := t.TempDir()

	origProbe := GNBProxySupported
	GNBProxySupported = func() (bool, string) { return true, "mock p2" }
	t.Cleanup(func() { GNBProxySupported = origProbe })

	env := &domain.BundleEnvelope{
		Driver: "gnb",
		Node:   domain.NodeRef{ID: "5063883630803570"},
		Network: domain.NetworkIntent{
			Proxy: &domain.ProxyPermission{Enabled: true},
		},
	}

	// 初始化 active online 源与 proxy 插件配置，模拟用户在 UI 里启用出口。
	store := &config.Store{Root: home}
	if err := store.SaveMode(&domain.ModeFile{
		Schema: 2,
		Mode:   domain.ModeOnline,
		Active: domain.ActiveTarget{TenantID: "9007199254740991", NodeID: "5063883630803570", Driver: domain.DriverTypeGNB},
	}); err != nil {
		t.Fatal(err)
	}
	src, _, err := store.ActiveSource()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SavePlugin(utils.PluginsConfDir(src), &domain.PluginConfig{
		Schema:    2,
		Plugin:    domain.PluginNameProxy,
		Enabled:   true,
		Autostart: true,
		Config:    json.RawMessage(`{"exits":[{"node_id":"4997342800601732","via":"10.182.236.180","weight":10,"order":13,"enabled":true}],"max_exits":1}`),
	}); err != nil {
		t.Fatal(err)
	}

	// 1) 初始磁盘是旧的 role server；写入新投影应返回 changed=true。
	oldBody := "# stale\nrole server\nproxy on\ningress_open on\n"
	proxyPath := filepath.Join(confDir, "proxy.conf")
	if err := os.WriteFile(proxyPath, []byte(oldBody), 0o644); err != nil {
		t.Fatal(err)
	}

	changed, err := syncGnbProxyConfIfChanged(confDir, env)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !changed {
		t.Fatal("expected changed=true when proxy.conf differs from rendered config")
	}
	got, err := os.ReadFile(proxyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "exit 4997342800601732") {
		t.Fatalf("expected exit 4997342800601732 in proxy.conf, got:\n%s", string(got))
	}

	// 2) 再次调用内容完全一致，应返回 changed=false（不触发无意义 reload）。
	changed, err = syncGnbProxyConfIfChanged(confDir, env)
	if err != nil {
		t.Fatalf("unexpected error on second call: %v", err)
	}
	if changed {
		t.Fatal("expected changed=false when proxy.conf is already up to date")
	}

	calls := 0
	reload := func() error {
		calls++
		if calls == 1 {
			return os.ErrInvalid
		}
		return nil
	}
	if finishProxyReload(confDir, func() (bool, error) { return false, os.ErrInvalid }, reload) == nil {
		t.Fatal("status failure ignored")
	}
	running := func() (bool, error) { return true, nil }
	if finishProxyReload(confDir, running, reload) == nil {
		t.Fatal("reload failure ignored")
	}
	for i := 0; i < 2; i++ {
		if err := finishProxyReload(confDir, running, reload); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 2 {
		t.Fatalf("expected failed reload and one retry, got %d", calls)
	}
	if err := os.WriteFile(proxyPath, []byte(oldBody), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := syncGnbProxyConfIfChanged(confDir, env); err != nil {
		t.Fatal(err)
	}
	if err := finishProxyReload(confDir, func() (bool, error) { return false, nil }, reload); err != nil {
		t.Fatal(err)
	}
	if err := finishProxyReload(confDir, running, reload); err != nil || calls != 2 {
		t.Fatal("stopped service should not reload")
	}
}
