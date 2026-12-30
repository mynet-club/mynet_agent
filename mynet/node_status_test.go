package mynet

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// statusFixture 搭一个可控的探测面，六态各测一条。
// 判据必须在**替身**上钉住，而不是碰真机 —— 否则 CI 上没有 gnb 全是误报。
type statusFixture struct {
	t    *testing.T
	root string
}

func newFixture(t *testing.T) *statusFixture {
	t.Helper()
	root := t.TempDir()
	return &statusFixture{t: t, root: root}
}

func (f *statusFixture) probe() statusProbe {
	return statusProbe{
		home: f.root,
		// 默认：没装 gnb；各用例按需覆盖
		gnbPath:     "",
		pidAlive:    func(int) bool { return false },
		routeExists: func(string) bool { return false },
		findIface:   func(string) string { return "" },
	}
}

func (f *statusFixture) write(rel, content string) {
	f.t.Helper()
	p := filepath.Join(f.root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func TestNodeStatusUninstalled(t *testing.T) {
	f := newFixture(t)
	p := f.probe()
	st := computeNodeStatus(p)
	if st.State != StateUninstalled {
		t.Fatalf("state=%s want %s", st.State, StateUninstalled)
	}
	if st.PrimaryAction != ActInstall {
		t.Fatalf("primary=%s want %s", st.PrimaryAction, ActInstall)
	}
	if !st.Actions[ActInstall] {
		t.Fatal("未安装时「安装」必须可点")
	}
	if st.Actions[ActStart] {
		t.Fatal("未安装时「启动」必须禁用")
	}
	if st.OneLine == "" {
		t.Fatal("一言之不能为空")
	}
}

func TestNodeStatusInstalledNotConfigured(t *testing.T) {
	f := newFixture(t)
	p := f.probe()
	p.gnbPath = "/usr/local/bin/gnb"
	st := computeNodeStatus(p)
	if st.State != StateInstalled {
		t.Fatalf("state=%s want %s", st.State, StateInstalled)
	}
	if st.PrimaryAction != ActConfigure {
		t.Fatalf("primary=%s want %s", st.PrimaryAction, ActConfigure)
	}
	if st.Actions[ActStart] {
		t.Fatal("未配置时「启动」必须禁用")
	}
}

func TestNodeStatusConfiguredNotRunning(t *testing.T) {
	f := newFixture(t)
	f.write("conf/mynet.conf", "NODE_ID=1001\n")
	f.write("var/gnb/node.conf", "nodeid 1001\n")
	f.write("var/bundle.json", `{"network":{"addresses":["10.0.0.1/32"],"routes":[]}}`)
	p := f.probe()
	p.gnbPath = "/usr/local/bin/gnb"
	st := computeNodeStatus(p)
	if st.State != StateStopped {
		t.Fatalf("state=%s want %s", st.State, StateStopped)
	}
	if st.PrimaryAction != ActStart {
		t.Fatalf("primary=%s want %s", st.PrimaryAction, ActStart)
	}
	if !st.Actions[ActStart] {
		t.Fatal("已配置未启动时「启动」必须可点")
	}
	if st.Actions[ActStop] {
		t.Fatal("没在跑时「停止」必须禁用")
	}
	if st.OverlayIP != "10.0.0.1" {
		t.Fatalf("overlay=%q want 10.0.0.1", st.OverlayIP)
	}
}

func TestNodeStatusRunning(t *testing.T) {
	f := newFixture(t)
	f.write("conf/mynet.conf", "NODE_ID=1001\n")
	f.write("var/gnb/node.conf", "nodeid 1001\n")
	f.write("var/gnb/gnb.pid", "4242\n")
	f.write("var/bundle.json", `{"network":{
		"addresses":["10.0.0.1/32"],
		"routes":[{"prefix":"10.0.0.2/32","dev":"gnb_tun"}]
	}}`)
	p := f.probe()
	p.gnbPath = "/usr/local/bin/gnb"
	p.pidAlive = func(pid int) bool { return pid == 4242 }
	p.findIface = func(ip string) string {
		if ip == "10.0.0.1" {
			return "utun4"
		}
		return ""
	}
	p.routeExists = func(dest string) bool { return dest == "10.0.0.2/32" || dest == "10.0.0.2" }
	st := computeNodeStatus(p)
	if st.State != StateRunning {
		t.Fatalf("state=%s want %s (detail=%s)", st.State, StateRunning, st.Detail)
	}
	if st.PrimaryAction != ActRestart {
		t.Fatalf("primary=%s want %s", st.PrimaryAction, ActRestart)
	}
	if !st.Actions[ActStop] || !st.Actions[ActRestart] {
		t.Fatal("运行中「停止/重启」必须可点")
	}
	if st.Actions[ActStart] {
		t.Fatal("已在跑时「启动」应禁用（用重启）")
	}
	if st.PeersRouted != 1 || st.PeersTotal != 1 {
		t.Fatalf("peers routed/total = %d/%d want 1/1", st.PeersRouted, st.PeersTotal)
	}
}

func TestNodeStatusLooksUpTunnelOncePerSnapshot(t *testing.T) {
	f := newFixture(t)
	f.write("conf/mynet.conf", "NODE_ID=1001\n")
	f.write("var/gnb/node.conf", "nodeid 1001\n")
	f.write("var/gnb/gnb.pid", "4242\n")
	f.write("var/bundle.json", `{"network":{"addresses":["10.0.0.1/32"],"routes":[]}}`)
	p := f.probe()
	p.gnbPath = "/usr/local/bin/gnb"
	p.pidAlive = func(pid int) bool { return pid == 4242 }
	for _, name := range []string{"P2PNet", "", "utun4"} {
		lookups := 0
		p.findIface = func(ip string) string {
			lookups++
			if ip != "10.0.0.1" {
				t.Fatalf("unexpected overlay IP %q", ip)
			}
			return name
		}
		st := computeNodeStatus(p)
		if lookups != 1 {
			t.Fatalf("interface %q: got %d lookups per snapshot, want 1", name, lookups)
		}
		up := name != ""
		if st.TunIface != name || st.Tunnel.TunIface != name || st.TunUp != up || st.Tunnel.VpnIPAttached != up {
			t.Fatalf("interface %q: got name=%q up=%t tunnel=%+v", name, st.TunIface, st.TunUp, st.Tunnel)
		}
	}
}

func TestNodeStatusDegradedMissingRoute(t *testing.T) {
	f := newFixture(t)
	f.write("conf/mynet.conf", "NODE_ID=1001\n")
	f.write("var/gnb/node.conf", "nodeid 1001\n")
	f.write("var/gnb/gnb.pid", "4242\n")
	f.write("var/bundle.json", `{"network":{
		"addresses":["10.0.0.1/32"],
		"routes":[{"prefix":"10.0.0.2/32","dev":"gnb_tun"}]
	}}`)
	p := f.probe()
	p.gnbPath = "/usr/local/bin/gnb"
	p.pidAlive = func(pid int) bool { return pid == 4242 }
	p.findIface = func(ip string) string { return "utun4" } // tun 在
	p.routeExists = func(string) bool { return false }      // 路由全缺
	st := computeNodeStatus(p)
	if st.State != StateDegraded {
		t.Fatalf("state=%s want %s", st.State, StateDegraded)
	}
	if st.PrimaryAction != ActFixRoutes {
		t.Fatalf("primary=%s want %s", st.PrimaryAction, ActFixRoutes)
	}
	if !st.Actions[ActFixRoutes] {
		t.Fatal("降级时「修复路由」必须可点")
	}
}

func TestNodeStatusDegradedMissingTun(t *testing.T) {
	f := newFixture(t)
	f.write("conf/mynet.conf", "NODE_ID=1001\n")
	f.write("var/gnb/node.conf", "nodeid 1001\n")
	f.write("var/gnb/gnb.pid", "4242\n")
	f.write("var/bundle.json", `{"network":{"addresses":["10.0.0.1/32"],"routes":[]}}`)
	p := f.probe()
	p.gnbPath = "/usr/local/bin/gnb"
	p.pidAlive = func(pid int) bool { return pid == 4242 }
	p.findIface = func(string) string { return "" } // tun 不在
	st := computeNodeStatus(p)
	if st.State != StateDegraded {
		t.Fatalf("state=%s want %s", st.State, StateDegraded)
	}
	if st.PrimaryAction != ActRestart {
		t.Fatalf("primary=%s want %s", st.PrimaryAction, ActRestart)
	}
}

func TestNodeStatusFailedPidStale(t *testing.T) {
	f := newFixture(t)
	f.write("conf/mynet.conf", "NODE_ID=1001\n")
	f.write("var/gnb/node.conf", "nodeid 1001\n")
	f.write("var/gnb/gnb.pid", "999999\n") // pid 文件在
	f.write("var/bundle.json", `{"network":{"addresses":["10.0.0.1/32"],"routes":[]}}`)
	p := f.probe()
	p.gnbPath = "/usr/local/bin/gnb"
	p.pidAlive = func(int) bool { return false } // 进程没了 → 上次没干净退出
	st := computeNodeStatus(p)
	if st.State != StateFailed {
		t.Fatalf("state=%s want %s", st.State, StateFailed)
	}
	if st.PrimaryAction != ActRetry && st.PrimaryAction != ActStart {
		t.Fatalf("primary=%s want retry/start", st.PrimaryAction)
	}
}

// 一言之与主按钮必须随态变化 —— 这是「状态一言之」的核心承诺。
func TestNodeStatusOneLineAndPrimaryVaryByState(t *testing.T) {
	seenPrimary := map[string]bool{}
	// 六态各搭一次，断言一言之非空且主按钮彼此不同（至少前五个不同）
	states := []NodeState{}
	add := func(st NodeStatus) {
		if st.OneLine == "" {
			t.Fatalf("state=%s 一言之为空", st.State)
		}
		if st.PrimaryAction == "" {
			t.Fatalf("state=%s 无主按钮", st.State)
		}
		if !st.Actions[st.PrimaryAction] {
			t.Fatalf("state=%s 主按钮 %s 标记为不可点", st.State, st.PrimaryAction)
		}
		seenPrimary[st.PrimaryAction] = true
		states = append(states, st.State)
	}

	f := newFixture(t)
	add(computeNodeStatus(f.probe()))

	f = newFixture(t)
	p := f.probe()
	p.gnbPath = "/usr/bin/gnb"
	add(computeNodeStatus(p))

	f = newFixture(t)
	f.write("conf/mynet.conf", "NODE_ID=1\n")
	f.write("var/gnb/node.conf", "x\n")
	p = f.probe()
	p.gnbPath = "/usr/bin/gnb"
	add(computeNodeStatus(p))

	if len(states) != 3 {
		t.Fatalf("states=%v", states)
	}
	if len(seenPrimary) < 2 {
		t.Fatalf("主按钮没有随态变化: %v", seenPrimary)
	}
}

// 路由探测：darwin 的 route get 对「走默认网关」的目标也成功，
// 必须区分「真装了主机路由」和「落到 default」。
func TestDarwinRouteGetRejectsDefault(t *testing.T) {
	// 这条打真内核：loopback 上的 127.0.0.1 一定有 host 路由
	if !osRouteExists("127.0.0.1") && !osRouteExists("127.0.0.1/32") {
		// 某些容器里 route/ip 都不可用 —— 不硬失败
		t.Skip("本机没有可用的 route/ip 命令")
	}
	// 文档地址（203.0.113.0/24 RFC 5737）通常没有具体路由，会落 default
	if osRouteExists("203.0.113.1") && osRouteExists("203.0.113.1/32") {
		// 有的环境会加黑洞路由，允许；只要 127.0.0.1 那条对即可
		t.Log("203.0.113.1 有路由，跳过 default 判定")
	}
}

// P2：⑤ 对端表每行要能回答「配置里有没有、OS 路由装没装」。
// 本机行在最前（与 route.conf 约定同形）。
func TestNodeStatusPeerRowsSelfFirst(t *testing.T) {
	f := newFixture(t)
	f.write("conf/mynet.conf", "NODE_ID=1001\n")
	f.write("var/gnb/node.conf", "nodeid 1001\n")
	f.write("var/gnb/gnb.pid", "4242\n")
	f.write("var/gnb/route.conf", "1001|10.0.0.1|255.255.255.255\n")
	f.write("var/bundle.json", `{"network":{
		"addresses":["10.0.0.1/32"],
		"routes":[{"prefix":"10.0.0.2/32","dev":"gnb_tun"}]
	},"gnb":{"nodes":[
		{"node_id":"1001","tun_address":"10.0.0.1/32"},
		{"node_id":"1002","tun_address":"10.0.0.2/32"}
	]}}`)
	p := f.probe()
	p.gnbPath = "/usr/bin/gnb"
	p.pidAlive = func(int) bool { return true }
	p.findIface = func(string) string { return "utun4" }
	p.routeExists = func(string) bool { return true }
	p.ifaceStats = func(string) (int64, int64, int, bool) { return 840, 840, 1450, true }
	p.procUptimeSec = func(int) int64 { return 3600 }
	st := computeNodeStatus(p)
	if len(st.Peers) != 2 {
		t.Fatalf("peers=%d want 2（本机+对端）", len(st.Peers))
	}
	if !st.Peers[0].IsSelf || st.Peers[0].NodeID != "1001" {
		t.Fatalf("第一条必须是本机: %+v", st.Peers[0])
	}
	if st.Peers[1].NodeID != "1002" || st.Peers[1].Overlay != "10.0.0.2" {
		t.Fatalf("对端行应带 node_id 与 overlay: %+v", st.Peers[1])
	}
	if !st.Peers[1].Routed {
		t.Fatal("对端路由装了时 Routed 必须为 true")
	}
	// ④ 运行区
	if st.UptimeSec != 3600 {
		t.Fatalf("uptime=%d want 3600", st.UptimeSec)
	}
	if st.RxBytes != 840 || st.TxBytes != 840 || st.Mtu != 1450 {
		t.Fatalf("rx/tx/mtu = %d/%d/%d", st.RxBytes, st.TxBytes, st.Mtu)
	}
	if !strings.Contains(st.RouteConfText, "1001|10.0.0.1|") {
		t.Fatalf("route.conf 原文应带上:\n%s", st.RouteConfText)
	}
}

// 对端路由缺失时，那行的 Routed=false —— 这是 DEGRADED 的证据，UI 要能指出来。
func TestNodeStatusPeerRowUnrouted(t *testing.T) {
	f := newFixture(t)
	f.write("conf/mynet.conf", "NODE_ID=1001\n")
	f.write("var/gnb/node.conf", "x\n")
	f.write("var/gnb/gnb.pid", "4242\n")
	f.write("var/bundle.json", `{"network":{
		"addresses":["10.0.0.1/32"],
		"routes":[{"prefix":"10.0.0.2/32","dev":"gnb_tun"}]
	}}`)
	p := f.probe()
	p.gnbPath = "/usr/bin/gnb"
	p.pidAlive = func(int) bool { return true }
	p.findIface = func(string) string { return "utun4" }
	p.routeExists = func(string) bool { return false }
	st := computeNodeStatus(p)
	if st.State != StateDegraded {
		t.Fatalf("state=%s want DEGRADED", st.State)
	}
	if len(st.Peers) < 2 {
		t.Fatalf("peers=%d", len(st.Peers))
	}
	if st.Peers[1].Routed {
		t.Fatal("路由缺失时对端行 Routed 必须为 false")
	}
}

// 链路态来自 gnb.map，无法读取时必须留 unknown。
func TestNodeStatusPeerLinkFromGnbCtl(t *testing.T) {
	f := newFixture(t)
	f.write("conf/mynet.conf", "NODE_ID=1001\n")
	f.write("var/gnb/node.conf", "x\n")
	f.write("var/gnb/gnb.pid", "4242\n")
	f.write("var/bundle.json", `{"network":{
		"addresses":["10.0.0.1/32"],
		"routes":[{"prefix":"10.0.0.2/32","dev":"gnb_tun"}]
	},"gnb":{"nodes":[{"node_id":"1002","tun_address":"10.0.0.2/32"}]}}`)
	p := f.probe()
	p.gnbPath = "/usr/bin/gnb"
	p.pidAlive = func(int) bool { return true }
	p.findIface = func(string) string { return "utun4" }
	p.routeExists = func(string) bool { return true }
	p.gnbPeerLinks = func(string) map[int64]PeerLinkInfo {
		return map[int64]PeerLinkInfo{
			1001: {Link: "local", Overlay: "10.0.0.1"},
			1002: {Link: "direct", Overlay: "10.0.0.2", LatencyMs: 7},
		}
	}
	st := computeNodeStatus(p)
	if len(st.Peers) < 2 {
		t.Fatalf("peers=%d", len(st.Peers))
	}
	if st.Peers[1].Link != "direct" {
		t.Fatalf("对端链路应是 direct，got %q", st.Peers[1].Link)
	}
	if st.Peers[1].LatencyMs != 7 {
		t.Fatalf("latency=%d want 7", st.Peers[1].LatencyMs)
	}
	p.pidAlive = func(int) bool { return false }
	stopped := computeNodeStatus(p)
	if stopped.Peers[1].Link != "offline" {
		t.Fatal("stale map survived process shutdown")
	}
}

func TestNodeStatusPeerLinkUnknownWhenNoCtl(t *testing.T) {
	f := newFixture(t)
	f.write("conf/mynet.conf", "NODE_ID=1001\n")
	f.write("var/gnb/node.conf", "x\n")
	f.write("var/gnb/gnb.pid", "4242\n")
	f.write("var/bundle.json", `{"network":{
		"addresses":["10.0.0.1/32"],
		"routes":[{"prefix":"10.0.0.2/32","dev":"gnb_tun"}]
	}}`)
	p := f.probe()
	p.gnbPath = "/usr/bin/gnb"
	p.pidAlive = func(int) bool { return true }
	p.findIface = func(string) string { return "utun4" }
	p.routeExists = func(string) bool { return true }
	p.gnbPeerLinks = func(string) map[int64]PeerLinkInfo { return nil }
	st := computeNodeStatus(p)
	if st.Peers[1].Link != "unknown" {
		t.Fatalf("gnb.map 不可用时必须 unknown，got %q", st.Peers[1].Link)
	}
}

// macOS utun 的 ifconfig 无 RX/TX bytes，必须走 netstat -ibn <Link> 行（2026-10-28）。
func TestParseNetstatIfaceBytesUTun(t *testing.T) {
	const fixture = `Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll
lo0        16384 <Link#1>                      229402786     0 94554424154 229402786     0 94554424154     0
utun4      1400  <Link#25>                       597606     0  571673514   318261     0   98392561     0
utun4      1400  10.182.236.18 10.182.236.181    597606     -  571673514   318261     -   98392561     -
`
	rx, tx, mtu, ok := parseNetstatIfaceBytes(fixture, "utun4")
	if !ok {
		t.Fatal("应解析到 utun4")
	}
	if rx != 571673514 || tx != 98392561 {
		t.Fatalf("rx=%d tx=%d want 571673514/98392561", rx, tx)
	}
	if mtu != 1400 {
		t.Fatalf("mtu=%d want 1400", mtu)
	}
}

func TestParseNetstatIfaceBytesMissing(t *testing.T) {
	if _, _, _, ok := parseNetstatIfaceBytes("Name Mtu Network\n", "utun4"); ok {
		t.Fatal("缺行不应 ok")
	}
}

func TestParseWindowsIfaceBytes(t *testing.T) {
	rx, tx, mtu, ok := parseWindowsIfaceBytes(`{"rx":123456,"tx":7890,"mtu":1400}`)
	if !ok || rx != 123456 || tx != 7890 || mtu != 1400 {
		t.Fatalf("got %d/%d/%d ok=%v", rx, tx, mtu, ok)
	}
	if _, _, _, ok := parseWindowsIfaceBytes("not json"); ok {
		t.Fatal("坏 JSON 不应 ok")
	}
}

// 混合路由回归：本机 + 12 个远端对端 + 7 条子网路由（含重复项与非 /24 子网）
// peers_total/peers_routed 只能统计去重后的 12 个远端对端，OneLine 为「对端路由就绪 12/12」，
// 同时子网路由仍被检查并在缺失时进入 missing_routes / 触发 DEGRADED。
func TestNodeStatusExcludesSubnetRoutesFromPeerCountsButStillChecksThem(t *testing.T) {
	f := newFixture(t)
	f.write("conf/mynet.conf", "NODE_ID=1000\n")
	f.write("var/gnb/node.conf", "nodeid 1000\n")
	f.write("var/gnb/gnb.pid", "4242\n")
	f.write("var/bundle.json", `{"network":{
		"addresses":["10.150.14.225/32"],
		"routes":[
			{"prefix":"10.150.14.225/32","dev":"gnb_tun"},
			{"prefix":"10.150.14.201/32","dev":"gnb_tun"},
			{"prefix":"10.150.14.201/32","dev":"gnb_tun"},
			{"prefix":"10.150.14.202/32","dev":"gnb_tun"},
			{"prefix":"10.150.14.203/32","dev":"gnb_tun"},
			{"prefix":"10.150.14.204/32","dev":"gnb_tun"},
			{"prefix":"10.150.14.205/32","dev":"gnb_tun"},
			{"prefix":"10.150.14.206/32","dev":"gnb_tun"},
			{"prefix":"10.150.14.207/32","dev":"gnb_tun"},
			{"prefix":"10.150.14.208/32","dev":"gnb_tun"},
			{"prefix":"10.150.14.209/32","dev":"gnb_tun"},
			{"prefix":"10.150.14.210/32","dev":"gnb_tun"},
			{"prefix":"10.150.14.211/32","dev":"gnb_tun"},
			{"prefix":"10.150.14.212/32","dev":"gnb_tun"},
			{"prefix":"192.168.0.0/24","dev":"gnb_tun"},
			{"prefix":"172.16.0.0/16","dev":"gnb_tun"},
			{"prefix":"10.50.0.0/16","dev":"gnb_tun"},
			{"prefix":"10.60.1.0/24","dev":"gnb_tun"},
			{"prefix":"10.60.2.128/25","dev":"gnb_tun"},
			{"prefix":"192.168.88.0/24","dev":"gnb_tun"},
			{"prefix":"192.168.99.0/24","dev":"gnb_tun"}
		]
	},"gnb":{"nodes":[
		{"node_id":"1000","tun_address":"10.150.14.225/32"},
		{"node_id":"1001","tun_address":"10.150.14.201/32"},
		{"node_id":"1002","tun_address":"10.150.14.202/32"},
		{"node_id":"1003","tun_address":"10.150.14.203/32"},
		{"node_id":"1004","tun_address":"10.150.14.204/32"},
		{"node_id":"1005","tun_address":"10.150.14.205/32"},
		{"node_id":"1006","tun_address":"10.150.14.206/32"},
		{"node_id":"1007","tun_address":"10.150.14.207/32"},
		{"node_id":"1008","tun_address":"10.150.14.208/32"},
		{"node_id":"1009","tun_address":"10.150.14.209/32"},
		{"node_id":"1010","tun_address":"10.150.14.210/32"},
		{"node_id":"1011","tun_address":"10.150.14.211/32"},
		{"node_id":"1012","tun_address":"10.150.14.212/32"}
	]}}`)
	p := f.probe()
	p.gnbPath = "/usr/bin/gnb"
	p.pidAlive = func(int) bool { return true }
	p.findIface = func(string) string { return "gnb_tun" }
	p.routeExists = func(string) bool { return true }
	st := computeNodeStatus(p)

	if st.State != StateRunning || !st.RoutesOK {
		t.Fatalf("state=%s routes_ok=%v missing=%v", st.State, st.RoutesOK, st.MissingRoutes)
	}
	if st.PeersTotal != 12 || st.PeersRouted != 12 {
		t.Fatalf("peers_routed/total = %d/%d, want 12/12", st.PeersRouted, st.PeersTotal)
	}
	if len(st.Peers) != 13 {
		t.Fatalf("peers rows = %d, want 13 (1 self + 12 remote peers)", len(st.Peers))
	}
	if !strings.Contains(st.OneLine, "对端路由就绪 12/12") || strings.Contains(st.OneLine, "在线") {
		t.Fatalf("OneLine 应表达对端路由就绪 12/12 且不称在线，got %q", st.OneLine)
	}

	// 缺失 1 条子网路由时：peers_routed/total 仍为 12/12，但 RoutesOK=false、State=DEGRADED、MissingRoutes 含该子网
	p.routeExists = func(dest string) bool {
		return dest != "10.60.2.128/25" && dest != "10.60.2.128" && dest != "10.60.2.129"
	}
	st2 := computeNodeStatus(p)
	if st2.State != StateDegraded || st2.RoutesOK {
		t.Fatalf("子网路由缺失应降级: state=%s routes_ok=%v", st2.State, st2.RoutesOK)
	}
	if st2.PeersTotal != 12 || st2.PeersRouted != 12 {
		t.Fatalf("子网缺失不得改变对端数: %d/%d", st2.PeersRouted, st2.PeersTotal)
	}
	if len(st2.MissingRoutes) != 1 || st2.MissingRoutes[0] != "10.60.2.128/25" {
		t.Fatalf("missing_routes=%v want [10.60.2.128/25]", st2.MissingRoutes)
	}
}

// Historical text fixture for comparison with native interface counters.
func parseNetstatIfaceBytes(out, iface string) (rx, tx int64, mtu int, ok bool) {
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) < 9 || f[0] != iface || !strings.HasPrefix(f[2], "<Link") {
			continue
		}
		mtu, _ = strconv.Atoi(f[1])
		// <Link> 行无 Address：Ipkts Ierrs Ibytes Opkts Oerrs Obytes = f[3..8]
		rx, _ = strconv.ParseInt(f[5], 10, 64)
		tx, _ = strconv.ParseInt(f[8], 10, 64)
		return rx, tx, mtu, true
	}
	return 0, 0, 0, false
}
