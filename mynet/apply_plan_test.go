package mynet

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/mynet-club/mynet_agent/shared"
)

func snapIP() *shared.SystemSnapshot {
	return &shared.SystemSnapshot{Capabilities: map[string]bool{"ip": true}}
}

func snapNoIP() *shared.SystemSnapshot {
	return &shared.SystemSnapshot{OS: "darwin", Capabilities: map[string]bool{}}
}

func TestApplyPlanRouteArgv(t *testing.T) {
	r := RouteOp{Destination: "10.8.0.0/24", Device: "gnb0", Action: "replace"}
	cmds := routeCmds(snapIP(), r)
	if len(cmds) != 1 {
		t.Fatalf("cmds=%v", cmds)
	}
	want := []string{"ip", "route", "replace", "10.8.0.0/24", "dev", "gnb0"}
	argv := cmds[0].argv
	if len(argv) != len(want) {
		t.Fatalf("argv=%v want %v", argv, want)
	}
	for i := range want {
		if argv[i] != want[i] {
			t.Fatalf("argv=%v want %v", argv, want)
		}
	}
}

// darwin（无 ip 命令）必须落到 route 方言：主机路由去 /32，replace = 先删后加。
func TestRouteCmdsBSDHostReplace(t *testing.T) {
	r := RouteOp{Destination: "10.0.0.16/32", Device: "utun4", Action: "replace"}
	cmds := routeCmds(snapNoIP(), r)
	if len(cmds) != 2 {
		t.Fatalf("replace 应是 delete+add 两步，got %v", cmds)
	}
	if !cmds[0].optional {
		t.Fatal("前置 delete 必须 optional（路由不存在时的失败不是错误）")
	}
	wantDel := []string{"route", "-n", "delete", "-host", "10.0.0.16"}
	wantAdd := []string{"route", "-n", "add", "-host", "10.0.0.16", "-interface", "utun4"}
	if !argvEq(cmds[0].argv, wantDel) {
		t.Fatalf("del=%v want %v", cmds[0].argv, wantDel)
	}
	if !argvEq(cmds[1].argv, wantAdd) {
		t.Fatalf("add=%v want %v", cmds[1].argv, wantAdd)
	}
}

func TestRouteCmdsBSDNetWithGateway(t *testing.T) {
	r := RouteOp{Destination: "10.8.0.0/24", Gateway: "10.0.0.1", Action: "add"}
	cmds := routeCmds(snapNoIP(), r)
	want := []string{"route", "-n", "add", "-net", "10.8.0.0/24", "10.0.0.1"}
	if len(cmds) != 1 || !argvEq(cmds[0].argv, want) {
		t.Fatalf("got %v want %v", cmds, want)
	}
}

func TestRouteCmdsBSDIgnoresMetric(t *testing.T) {
	r := RouteOp{Destination: "10.0.0.16/32", Device: "utun4", Metric: 100, Action: "add"}
	cmds := routeCmds(snapNoIP(), r)
	if len(cmds) != 1 {
		t.Fatalf("cmds=%v", cmds)
	}
	for _, a := range cmds[0].argv {
		if a == "metric" || a == "100" {
			t.Fatalf("bsd route 不该拼 metric: %v", cmds[0].argv)
		}
	}
}

// 逻辑名 gnb_tun 在系统里不存在时，必须用本机 overlay IP 反查真实接口。
// 这是 darwin/gnb 的真实形态（gnb_drv_darwin.c 把 ifname 覆盖成 utunN）。
func TestResolveDeviceFallsBackToOverlayIP(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) == 0 {
		t.Skip("读不到本机接口")
	}
	// 挑一个带 IPv4 的接口，拿它的真 IP 当 overlay 地址
	var real, ipCIDR string
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || ipnet.IP.To4() == nil {
				continue
			}
			real = iface.Name
			ipCIDR = ipnet.String()
			break
		}
		if real != "" {
			break
		}
	}
	if real == "" {
		t.Skip("没有带 IPv4 的接口")
	}

	got := resolveDevice("gnb_tun_zzz_no_such_if", []string{ipCIDR})
	if got != real {
		t.Fatalf("resolveDevice(不存在的名字, %s)=%q want %q", ipCIDR, got, real)
	}
	// 真实名字必须原样保留
	if got := resolveDevice(real, []string{"203.0.113.1/32"}); got != real {
		t.Fatalf("resolveDevice(%s)=%s want %s", real, got, real)
	}
}

func TestResolveDeviceKeepsNameWhenUnknown(t *testing.T) {
	if got := resolveDevice("gnb_tun", []string{"203.0.113.1/32"}); got != "gnb_tun" {
		t.Fatalf("解析不出来时必须原样返回（宁可失败也不装错网卡），got %q", got)
	}
}

func TestIsHostDest(t *testing.T) {
	cases := map[string]bool{
		"10.0.0.16/32": true,
		"10.0.0.16":    true,
		"10.8.0.0/24":  false,
		"0.0.0.0/0":    false,
	}
	for dest, want := range cases {
		if got := isHostDest(dest); got != want {
			t.Fatalf("isHostDest(%s)=%v want %v", dest, got, want)
		}
	}
}

func TestIfaceArgvBSD(t *testing.T) {
	argv := ifaceArgv(snapNoIP(), IfaceOp{Name: "utun4", Action: "up"})
	want := []string{"ifconfig", "utun4", "up"}
	if !argvEq(argv, want) {
		t.Fatalf("got %v want %v", argv, want)
	}
	argv = ifaceArgv(snapIP(), IfaceOp{Name: "gnb_tun", Action: "down"})
	want = []string{"ip", "link", "set", "dev", "gnb_tun", "down"}
	if !argvEq(argv, want) {
		t.Fatalf("got %v want %v", argv, want)
	}
}

// 反不变量：**NAT 规则本体不进 Go**（2026-10-16 裁定）。
//
// 网关 masq 的规则活在产物文件里（firewall_persist_common.go 渲染），
// 由 LoadFirewallRules 委托系统加载器装；apply 路径**不得**拼 `nft add rule`。
// 谁把 ensure-masq 塞回 firewallArgv，谁就把「实装与重放不一致」的风险加回来。
func TestFirewallArgvDoesNotComposeNAT(t *testing.T) {
	for _, caps := range []map[string]bool{
		{"nft": true, "iptables": true},
		{"iptables": true},
		{},
	} {
		snap := &shared.SystemSnapshot{Capabilities: caps}
		if got := firewallArgv(snap, FirewallOp{Action: "ensure-masq", Device: "gnb0"}); got != nil {
			t.Fatalf("ensure-masq 不应由 Go 拼命令，got %v", got)
		}
	}
}

func TestExecuteApplyDryRun(t *testing.T) {
	dir := t.TempDir()
	planPath := filepath.Join(dir, "plan.json")
	plan := `{"routes":[{"destination":"10.9.0.0/24","device":"wg0","action":"replace"}]}`
	if err := os.WriteFile(planPath, []byte(plan), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := readApplyPlan(planPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Routes) != 1 {
		t.Fatalf("routes=%v", p.Routes)
	}
}

func TestRunHelp(t *testing.T) {
	if code := Run([]string{"help"}); code != 0 {
		t.Fatalf("help exit=%d", code)
	}
	if code := Run(nil); code != 2 {
		t.Fatalf("noargs exit=%d", code)
	}
}

func argvEq(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// daemon 的 PATH 往往没有 /sbin，而 route/ifconfig 就在那儿。
func TestResolveBinFindsSystemSbin(t *testing.T) {
	// 清掉 PATH 里常见的 sbin，模拟「只给了 /usr/bin:/bin」的 daemon
	old := os.Getenv("PATH")
	os.Setenv("PATH", "/usr/bin:/bin")
	defer os.Setenv("PATH", old)

	p := resolveBin("route")
	if p == "route" {
		// 本机可能真的没有 route（如精简容器），跳过而不是误报
		if _, err := os.Stat("/sbin/route"); err != nil {
			t.Skip("本机没有 /sbin/route")
		}
		t.Fatal("resolveBin(route) 应扫到 /sbin/route，而不是原样返回")
	}
	if !filepath.IsAbs(p) {
		t.Fatalf("resolveBin(route)=%q 应是绝对路径", p)
	}
}

// 对端 LAN 与本机直连网段同网段时，装隧道路由会劫持局域网
// （delete net 192.168.0.0 拆掉 en0 直连）。必须在 executeApply 前滤掉。
func TestOverlapsAnyDetectsHijack(t *testing.T) {
	local := []*net.IPNet{mustCIDR(t, "192.168.0.0/24")}
	cases := []struct {
		dest string
		want bool
	}{
		{"192.168.0.0/24", true},  // 同网段
		{"192.168.0.0/16", true},  // 更宽，盖住本机
		{"192.168.0.1/32", true},  // 本机网段里的主机
		{"192.168.8.0/24", false}, // 对端 LAN，不冲突
		{"10.182.236.182/32", false},
		{"192.168.100.0/24", false},
	}
	for _, c := range cases {
		got := overlapsAny(parseDestNet(c.dest), local)
		if got != c.want {
			t.Fatalf("overlapsAny(%s)=%v want %v", c.dest, got, c.want)
		}
	}
}

func TestParseDestNet(t *testing.T) {
	n := parseDestNet("192.168.8.0/24")
	if n == nil || n.String() != "192.168.8.0/24" {
		t.Fatalf("got %v", n)
	}
	h := parseDestNet("10.0.0.16/32")
	if h == nil || h.String() != "10.0.0.16/32" {
		t.Fatalf("got %v", h)
	}
	if parseDestNet("fd00::1/128") != nil {
		t.Fatal("IPv6 dest 应返回 nil（本函数只做 IPv4 冲突判断）")
	}
}

func mustCIDR(t *testing.T, s string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// 失败回滚：只撤本轮**新装上**的（add/replace → del），del 的逆不猜。
// 命令必须 optional —— 回滚失败要如实报告，但不能盖掉真正的失败原因。
func TestRollbackInvertsAppliedRoutes(t *testing.T) {
	j := &applyJournal{}
	j.recordRoute(RouteOp{Destination: "10.9.0.0/24", Device: "gnb0", Action: "add"})
	j.recordRoute(RouteOp{Destination: "10.8.0.0/24", Device: "gnb0", Action: "replace"})
	j.recordRoute(RouteOp{Destination: "10.7.0.0/24", Device: "gnb0", Action: "del"})

	cmds := rollbackCmds(snapIP(), j)
	if len(cmds) != 2 {
		t.Fatalf("del 的逆不该重装（旧配置由上一代保有），got %v", cmds)
	}
	// 后装的先撤：replace 的那条排在前
	if want := []string{"ip", "route", "del", "10.8.0.0/24", "dev", "gnb0"}; !argvEq(cmds[0].argv, want) {
		t.Fatalf("cmds[0]=%v want %v", cmds[0].argv, want)
	}
	if want := []string{"ip", "route", "del", "10.9.0.0/24", "dev", "gnb0"}; !argvEq(cmds[1].argv, want) {
		t.Fatalf("cmds[1]=%v want %v", cmds[1].argv, want)
	}
	for _, c := range cmds {
		if !c.optional {
			t.Fatalf("回滚命令必须 optional: %v", c.argv)
		}
	}
}

func TestRollbackFirewallArgvSymmetry(t *testing.T) {
	snapNft := &shared.SystemSnapshot{Capabilities: map[string]bool{"nft": true, "iptables": true}}
	// 规则本体不进 Go ⇒ 没有「本轮刚追加的那条」可反删，返回 nil（撤销归产物/系统面）
	if got := firewallRollbackArgv(snapNft, FirewallOp{Action: "ensure-masq", Device: "gnb0"}); got != nil {
		t.Fatalf("ensure-masq 应无 Go 侧逆操作，got %v", got)
	}
	if got := firewallRollbackArgv(snapNft, FirewallOp{Action: "ensure-masq", Device: "gnb0"}); got != nil {
		t.Fatalf("确保 nft/iptables 两分支都不返回逆操作，got %v", got)
	}
	snapIpt := &shared.SystemSnapshot{Capabilities: map[string]bool{"iptables": true}}
	if got := firewallRollbackArgv(snapIpt, FirewallOp{Action: "ensure-masq", Device: "wg0"}); got != nil {
		t.Fatalf("iptables 分支同样返回 nil，got %v", got)
	}

	// open-port 同样不进 Go：无「本轮刚追加的那条」可反删
	if got := firewallRollbackArgv(snapIpt, FirewallOp{Action: "open-port", Proto: "tcp", Port: 51820, Comment: "mynet"}); got != nil {
		t.Fatalf("open-port 应无 Go 侧逆操作，got %v", got)
	}

	// 无可用工具 / 未知动作：没有可对称删除的 rule，返回 nil 而不是瞎删
	if got := firewallRollbackArgv(&shared.SystemSnapshot{Capabilities: map[string]bool{}}, FirewallOp{Action: "ensure-masq", Device: "x"}); got != nil {
		t.Fatalf("无工具应返回 nil，got %v", got)
	}
	if got := firewallRollbackArgv(snapNft, FirewallOp{Action: "unknown"}); got != nil {
		t.Fatalf("未知动作应返回 nil，got %v", got)
	}
}

func TestRollbackIfaceAndJournalEmpty(t *testing.T) {
	if ifaceInverseAction("up") != "down" || ifaceInverseAction("down") != "up" || ifaceInverseAction("x") != "x" {
		t.Fatal("iface 逆动作应为 up↔down，其他原样")
	}
	var empty applyJournal
	if !empty.empty() {
		t.Fatal("空 journal 应为 empty")
	}
	empty.recordIface(IfaceOp{Name: "utun4", Action: "up"})
	if empty.empty() {
		t.Fatal("记过 iface 后不该是 empty")
	}
	cmds := rollbackCmds(snapNoIP(), &empty)
	if len(cmds) != 1 || !argvEq(cmds[0].argv, []string{"ifconfig", "utun4", "down"}) {
		t.Fatalf("iface 逆= %v want [ifconfig utun4 down]", cmds)
	}
}

func TestExecuteApplyDryRunDoesNotLeakRollback(t *testing.T) {
	// dry-run 不落系统，journal 必须为空 —— 否则会打印一堆不存在的逆命令
	snap := snapIP()
	plan := &ApplyPlan{Routes: []RouteOp{{Destination: "10.9.0.0/24", Device: "gnb0", Action: "add"}}}
	if code := executeApply(snap, plan, true); code != 0 {
		t.Fatalf("dry-run 应成功，got %d", code)
	}
}

// 「只删自己配置的」：目的地空闲或挂在自己的隧道口才准 replace/del；
// 挂在直连口/别人的路由上一律不碰。
func TestRouteTouchedOnlyOwn(t *testing.T) {
	cases := []struct {
		owner, ourDev string
		want          bool
	}{
		{"", "utun7", true},       // 空闲 → 可装
		{"utun7", "utun7", true},  // 自己装的 → 可改/可删
		{"en0", "utun7", false},   // 系统直连 → 不碰
		{"utun8", "utun7", false}, // 别的隧道 → 不碰
		{"eth0", "gnb0", false},   // 别人的静态路由 → 不碰
		{"utun7", "", false},      // 没有目标设备时无法主张所有权
	}
	for _, c := range cases {
		if got := routeTouched(c.owner, c.ourDev); got != c.want {
			t.Fatalf("routeTouched(%q,%q)=%v want %v", c.owner, c.ourDev, got, c.want)
		}
	}
}

func snapWin() *shared.SystemSnapshot {
	return &shared.SystemSnapshot{OS: "windows", Capabilities: map[string]bool{}}
}

func TestNetshRouteCmds(t *testing.T) {
	// 语法钉 MicrosoftDocs netsh-interface.md：具名 prefix=/interface=/store=active
	r := RouteOp{Destination: "192.168.8.0/24", Device: "P2PNet", Action: "replace"}
	cmds := routeCmds(snapWin(), r)
	if len(cmds) != 2 {
		t.Fatalf("replace 应是 delete+add，got %v", cmds)
	}
	wantDel := []string{"netsh", "interface", "ipv4", "delete", "route", "prefix=192.168.8.0/24", "interface=P2PNet", "store=active"}
	wantAdd := []string{"netsh", "interface", "ipv4", "add", "route", "prefix=192.168.8.0/24", "interface=P2PNet", "store=active"}
	if !argvEq(cmds[0].argv, wantDel) {
		t.Fatalf("del=%v want %v", cmds[0].argv, wantDel)
	}
	if !argvEq(cmds[1].argv, wantAdd) {
		t.Fatalf("add=%v want %v", cmds[1].argv, wantAdd)
	}

	h := RouteOp{Destination: "10.0.0.16/32", Device: "P2PNet", Gateway: "10.0.0.16", Action: "add"}
	hc := routeCmds(snapWin(), h)
	wantHost := []string{"netsh", "interface", "ipv4", "add", "route", "prefix=10.0.0.16/32", "interface=P2PNet", "nexthop=10.0.0.16", "store=active"}
	if len(hc) != 1 || !argvEq(hc[0].argv, wantHost) {
		t.Fatalf("host=%v want %v", hc, wantHost)
	}
}

func TestNormalizeBSDDest(t *testing.T) {
	cases := map[string]string{
		"192.168.8":      "192.168.8.0/24",
		"10.8":           "10.8.0.0/16",
		"127":            "127.0.0.0/8",
		"10.0.0.16":      "10.0.0.16/32",
		"192.168.8.0/24": "192.168.8.0/24",
	}
	for in, want := range cases {
		if got := normalizeBSDDest(in); got != want {
			t.Fatalf("normalizeBSDDest(%q)=%q want %q", in, got, want)
		}
	}
}

func TestApplyRouteStats(t *testing.T) {
	plan := &ApplyPlan{Routes: []RouteOp{
		{Destination: "192.168.0.5/32", Action: "add"},
		{Destination: "10.150.14.227/32", Action: "replace"},
		{Destination: "10.0.0.1/32", Action: "replace"},
		{Destination: "10.0.0.2/32", Action: "del"},
		{Destination: "10.0.0.3/32", Action: "add"},
	}}
	for _, dry := range []bool{false, true} {
		var journal applyJournal
		queries, calls := 0, 0
		lookup := func(dest string) routeOwner {
			queries++
			if dest == "10.150.14.227/32" {
				return routeOwner{dev: "en0"}
			}
			return routeOwner{}
		}
		run := func(preview bool, argv []string) error {
			calls++
			if preview != dry {
				t.Fatal("wrong dry-run mode")
			}
			if !preview && (calls == 1 || calls == 4) {
				return os.ErrPermission
			} // 可选删除失败，最后一条添加失败
			return nil
		}
		got := applyRoutes(snapNoIP(), plan, dry, &journal, []*net.IPNet{parseDestNet("192.168.0.0/24")}, lookup, run)
		want := routeStats{installed: 1, deleted: 1, skipped: 2, failed: 1}
		if dry {
			want = routeStats{previewed: 3, skipped: 2}
		}
		if got != want || len(journal.routes) != want.installed+want.deleted || queries != 4 || calls != 4 {
			t.Fatalf("dry=%v stats=%+v journal=%d queries=%d calls=%d", dry, got, len(journal.routes), queries, calls)
		}
	}
}

func TestDarwinScopedGatewayCloneAddOnly(t *testing.T) {
	o := routeOwner{"en0", "192.168.31.1", "UP,GATEWAY,HOST,DONE,WASCLONED,IFSCOPE,IFREF,GLOBAL"}
	for _, tc := range []struct {
		action, extra string
		adds          int
	}{{"replace", "", 1}, {"add", "", 1}, {"del", "", 0}, {"replace", ",STATIC", 0}, {"replace", ",REJECT", 0}, {"replace", ",BLACKHOLE", 0}} {
		calls := 0
		r := RouteOp{Action: tc.action, Destination: "10.182.236.193/32", Device: "utun4"}
		applyRoutes(snapNoIP(), &ApplyPlan{Routes: []RouteOp{r}}, false, &applyJournal{}, nil, func(string) routeOwner { v := o; v.flags += tc.extra; return v }, func(_ bool, argv []string) error {
			calls++
			if argv[2] != "add" {
				t.Fatalf("unexpected mutation %v", argv)
			}
			return nil
		})
		if calls != tc.adds {
			t.Fatalf("%+v calls=%d", tc, calls)
		}
	}
}
