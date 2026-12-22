package mynet

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/mynet/upgrade"
)

func TestPickLatestMynetSemanticNotLexicographic(t *testing.T) {
	all := []upgrade.Artifact{
		{Platform: runtime.GOOS + "/" + runtime.GOARCH, Component: upgrade.ComponentMynet, Version: "0.9.0"},
		{Platform: runtime.GOOS + "/" + runtime.GOARCH, Component: upgrade.ComponentMynet, Version: "0.10.0"},
		{Platform: runtime.GOOS + "/" + runtime.GOARCH, Component: upgrade.ComponentMynet, Version: "0.2.0"},
		{Platform: runtime.GOOS + "/" + runtime.GOARCH, Component: upgrade.ComponentGNB, Version: "9.9.9"},
	}
	best := pickLatestMynet(all)
	if best == nil {
		t.Fatal("应挑出 mynet 组件")
	}
	// 字典序会挑 0.9.0；语义比较必须挑 0.10.0
	if best.Version != "0.10.0" {
		t.Fatalf("got %s want 0.10.0（字典序陷阱）", best.Version)
	}
}

func TestPickLatestMynetEmpty(t *testing.T) {
	if pickLatestMynet(nil) != nil {
		t.Fatal("空索引应返回 nil")
	}
	if pickLatestMynet([]upgrade.Artifact{{Platform: runtime.GOOS + "/" + runtime.GOARCH, Component: upgrade.ComponentGNB, Version: "1"}}) != nil {
		t.Fatal("无 mynet 组件应返回 nil")
	}
}

func TestPickLatestMynetPrerelease(t *testing.T) {
	all := []upgrade.Artifact{
		{Platform: runtime.GOOS + "/" + runtime.GOARCH, Component: upgrade.ComponentMynet, Version: "v0.0.0-e831eb8-dirty"},
		{Platform: runtime.GOOS + "/" + runtime.GOARCH, Component: upgrade.ComponentMynet, Version: "v0.1.0"},
	}
	best := pickLatestMynet(all)
	if best == nil || best.Version != "v0.1.0" {
		t.Fatalf("正式版应高于预发布，got %+v", best)
	}
}

func TestCmdUpdateUsage(t *testing.T) {
	if code := cmdUpdate([]string{"--bogus"}); code != 2 {
		t.Fatalf("非法参数应返回 2，实得 %d", code)
	}
	if code := cmdUpdate([]string{"--channel", "canary"}); code != 2 {
		t.Fatalf("非法 channel 应返回 2，实得 %d", code)
	}
	if code := cmdUpdate([]string{"--component", "kernel"}); code != 2 {
		t.Fatalf("非法 component 应返回 2，实得 %d", code)
	}
}

func TestParseUpdateArgsAndOrder(t *testing.T) {
	opts, err := parseUpdateArgs([]string{"--silent", "--channel=beta", "--component", "all", "--allow-unsigned"})
	if err != nil {
		t.Fatalf("parseUpdateArgs: %v", err)
	}
	if !opts.silent || !opts.allowUnsigned || opts.channel != "beta" || opts.component != "all" {
		t.Fatalf("unexpected opts: %+v", opts)
	}
	comps := resolveUpdateComponents("all")
	if len(comps) != 3 || comps[0] != upgrade.ComponentMynet || comps[1] != upgrade.ComponentUTC || comps[2] != upgrade.ComponentGNB {
		t.Fatalf("all 顺序应为 mynet -> utc -> gnb，实得 %+v", comps)
	}
}

func TestCmdUpdateCheckAndManualRollback(t *testing.T) {
	// 独立测试旧版非托管回滚，不读取开发机的托管安装代际。
	t.Setenv("MYNET_INSTALL_ROOT", t.TempDir())
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	oldVer := Version
	Version = "v0.5.0"
	defer func() { Version = oldVer }()

	platParts := strings.SplitN(upgrade.HostPlatform(), "/", 2)
	osName, archName := platParts[0], platParts[1]

	// 1. Mock ctl server returning v0.5.1 for mynet-cli
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/d/apps.json":
			fmt.Fprintf(w, `{"schema_version":"2","products":{"mynet-cli":{"name":"mynet-cli","latest":"v0.5.1","manifest_url":"/d/mynet-cli/manifest.json"}}}`)
		case "/d/mynet-cli/manifest.json":
			fmt.Fprintf(w, `{"schema_version":"2","project":"mynet-cli","latest_stable":"v0.5.1","versions":{"v0.5.1":{"channel":"stable","rollout_percent":100,"artifacts":[{"os":%q,"arch":%q,"file":"mynet.tgz","url":"%s/d/mynet.tgz","sha256":"abc","ext":"tgz","kind":"archive"}]}}}`, osName, archName, srv.URL)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	t.Setenv("MYNET_APPS_INDEX", srv.URL)

	// --check 发现 v0.5.1 应返回 10
	if code := cmdUpdate([]string{"--check", "--channel", "stable", "--component", "mynet"}); code != 10 {
		t.Fatalf("有新版本时 --check 应返回 10，实得 %d", code)
	}

	// 将 v0.5.1 加入黑名单后，--check 应跳过并返回 0
	stateDir := filepath.Join(home, "state")
	if err := upgrade.AddBlocked(stateDir, upgrade.ComponentMynet, "v0.5.1", "test rollback"); err != nil {
		t.Fatal(err)
	}
	if code := cmdUpdate([]string{"--check", "--channel", "stable", "--component", "mynet"}); code != 0 {
		t.Fatalf("被拉黑版本应跳过并返回 0，实得 %d", code)
	}

	// 2. --rollback 测试
	binDir := t.TempDir()
	binPath := filepath.Join(binDir, "mynet")
	if err := os.WriteFile(binPath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := upgrade.BeginPending(stateDir, upgrade.PendingUpgrade{
		Component:   upgrade.ComponentMynet,
		FromVersion: "v0.5.0",
		ToVersion:   "v0.5.2",
		BinDir:      binDir,
		Files:       []string{"mynet"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binPath, []byte("broken-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if code := cmdUpdate([]string{"--rollback"}); code != 0 {
		t.Fatalf("--rollback 应返回 0，实得 %d", code)
	}
	got, _ := os.ReadFile(binPath)
	if string(got) != "old-binary" {
		t.Fatalf("回滚后应恢复 old-binary，实得 %q", string(got))
	}
	if !upgrade.IsBlocked(stateDir, upgrade.ComponentMynet, "v0.5.2") {
		t.Fatal("回滚后应拉黑 v0.5.2")
	}
}

func TestNormalizeSum(t *testing.T) {
	if got := normalizeSum(" ABCDEF "); got != "abcdef" {
		t.Fatalf("got %q", got)
	}
}

func TestPickLatestMynetOnlyMatchingPlatform(t *testing.T) {
	all := []upgrade.Artifact{
		{Component: upgrade.ComponentMynet, Version: "v9.0.0", Platform: "linux/arm64"},
		{Component: upgrade.ComponentMynet, Version: "v2.0.0", Platform: "darwin/amd64"},
		{Component: upgrade.ComponentMynet, Version: "v0.1.0", Platform: "darwin/arm64"},
		{Component: upgrade.ComponentMynet, Version: "v0.1.1", Platform: "darwin/arm64"},
		{Component: upgrade.ComponentMynet, Version: "v99.0.0"},
	}
	// 自更新只要 archive；这些用例未标 ext 时按「可自更新」处理（向后兼容）
	for i := range all {
		if all[i].Ext == "" {
			all[i].Ext = "tgz"
			all[i].Kind = "archive"
		}
	}
	got := pickLatestMynetForPlatform(all, "darwin/arm64")
	if got == nil || got.Version != "v0.1.1" {
		t.Fatalf("wrong target: %+v", got)
	}
	if pickLatestMynetForPlatform(all, "windows/amd64") != nil {
		t.Fatal("must reject missing platform")
	}
}

// G4-C / CPI-76：自更新不得选 installer（exe）；OpenWrt 不得落到 linux 裸包。
func TestPickLatestSkipsInstallerAndOpenWrtNotLinux(t *testing.T) {
	all := []upgrade.Artifact{
		{Component: upgrade.ComponentMynet, Version: "v1.0.0", Platform: "windows/amd64", Ext: "exe", Kind: "installer"},
		{Component: upgrade.ComponentMynet, Version: "v1.0.0", Platform: "windows/amd64", Ext: "zip", Kind: "archive"},
		{Component: upgrade.ComponentMynet, Version: "v1.0.0", Platform: "linux/amd64", Ext: "tgz", Kind: "archive"},
		{Component: upgrade.ComponentMynet, Version: "v1.0.0", Platform: "openwrt/mipsel", Ext: "ipk", Kind: "installer"},
	}
	w := pickLatestMynetForPlatform(all, "windows/amd64")
	if w == nil || w.Ext != "zip" {
		t.Fatalf("windows 自更新应选 zip 而非 exe: %+v", w)
	}
	if pickLatestMynetForPlatform(all, "openwrt/mipsel") != nil {
		t.Fatal("openwrt 只有 ipk 装机件，自更新不得硬选（宁缺勿装错）")
	}
	l := pickLatestMynetForPlatform(all, "linux/amd64")
	if l == nil || l.Platform != "linux/amd64" {
		t.Fatal("linux 选自己的 tgz")
	}
}

func TestPickLatestMynetMipsAlias(t *testing.T) {
	all := []upgrade.Artifact{{
		Component: upgrade.ComponentMynet, Version: "v0.1.1",
		Platform: "linux/mipsel", Ext: "tgz", Kind: "archive",
	}}
	// HostPlatform 把 mipsle 归一成 mipsel 后再匹配
	if pickLatestMynetForPlatform(all, "linux/mipsel") == nil {
		t.Fatal("ctl mipsel alias required")
	}
}

func TestAgentAliasAndOfflineStatus(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	t.Setenv("MYNET_APPS_INDEX", "invalid")
	opts, err := parseUpdateArgs([]string{"--component=agent"})
	if err != nil || opts.component != "mynet" {
		t.Fatal(opts, err)
	}
	if cmdUpdate([]string{"--status"}) != 0 {
		t.Fatal("offline status failed")
	}
	if cmdUpdate([]string{"--rollback", "--check"}) != 2 {
		t.Fatal("ambiguous mutation allowed")
	}
}
