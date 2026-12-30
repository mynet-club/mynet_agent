package mynet

import (
	"net"
	"path/filepath"
	"strings"

	"github.com/mynet-club/mynet_agent/mynet/driver"
	"github.com/mynet-club/mynet_agent/shared/domain"
)

func probeWireGuard() []VPNDriverMetrics {
	iface, peers, err := driver.FirstWireGuard()
	if iface != "" {
		return []VPNDriverMetrics{projectPeers("wireguard", iface, peers)}
	}
	// A denied peer query is not evidence that the configured interface is down.
	if err != nil {
		if name, drv, ok := tunNameFromBundle(); ok && drv == domain.DriverTypeWireGuard {
			if nic, e := net.InterfaceByName(name); e == nil && nic.Flags&net.FlagUp != 0 {
				return []VPNDriverMetrics{{Driver: "wireguard", Interface: name, Up: true}}
			}
		}
	}
	return downProbeFallback(domain.DriverTypeWireGuard)
}

// probeGNB 探测 gnb。
//
// ⚠️ 与 probeWireGuard 同一条红线：**只要接口在就必须报出来**，不能返回 nil。
// 后端的 isVpnInterfaceDown() 把「心跳里没有 vpn_interfaces 段」直接判成
// 「网络不可用」→ markNodeOffline → 连 node_monitor 都不处理
// （NodeHeartbeatController.php:88-108）。少报 peer 数只是数据不全，
// 误报离线是**状态错误**。
//
// 历史兼容注意事项：
//  1. 接口名硬编码成 ""（`projectPeers("gnb", "", peers)`）。而 ifname 是
//     后端的 required_with:vpn_interfaces，空值会让整条心跳 422 ——
//     于是 heartbeat.go 干脆整段不发，还写着「后端的 isVpnInterfaceDown(null)
//     不会因此判节点下线」，**那句是错的**：源码第一行就是 empty() → return true。
//     实测后果：隧道 Direct Point to Point、ping 0% 丢包，而后端侧
//     Redis status=offline、node_monitor_snapshots 0 行、nodes.last_seen NULL。
func probeGNB() []VPNDriverMetrics {
	ifname, addrs := detectGNBInterface()
	if ifname == "" {
		return downProbeFallback(domain.DriverTypeGNB)
	}
	d := driver.NewGNBDriver(0)
	d.ConfDir = gnbProbeMapDir()
	peers, err := d.GetAllPeers()
	if err != nil {
		// gnb.map 是 0600 root:root（gnb 以 root 跑），而 mynetd 是非 root
		// 读不到 peer 数不影响接口存在的事实，
		// 照样上报，理由同 probeWireGuard。
		return []VPNDriverMetrics{{Driver: "gnb", Interface: ifname, Up: true, Addrs: addrs}}
	}
	m := projectPeers("gnb", ifname, peers)
	if len(m.Addrs) == 0 {
		m.Addrs = addrs // peer 的 tun 地址之外，本机地址从接口上取
	}

	return []VPNDriverMetrics{m}
}

// downProbeFallback tun 未起时的「down 格」探测（缺口⑥）：
// 期望口名（bundle 的 node.interface 权威）在、接口没起 —— 报 Up:false 的一格，
// 让心跳把「服务 active 但 tun 未起」的信号带上去（vpn_interfaces.*.status=down
// 是后端契约既有值，此前从不发；后端对 down 行与缺段同判离线，行为不变，
// 差别是信号可见：期望口名在场，不再是「什么都没有」）。
//
// 只在 bundle 的**主驱动**对得上时报：期望口名按驱动各自归属，
// gnb 节点的口名不能记到 wireguard 头上。期望口名拿不到就不报（不猜）。
func downProbeFallback(drv domain.VPNDriverType) []VPNDriverMetrics {
	name, bundleDrv, ok := tunNameFromBundle()
	if !ok || bundleDrv != drv {
		return nil
	}
	return []VPNDriverMetrics{{Driver: string(drv), Interface: name, Up: false}}
}

// countUpVPNIfaces 显示面口径的 VPN 口计数：只数 up 的活口。
// 探测面会报 tun 未起的 down 格（缺口⑥），`vpn=N` 这类摘要若按条数数，
// 一个没起来的口会被数成「1 个 VPN」——语义就变了。
func countUpVPNIfaces(ms []VPNDriverMetrics) int {
	n := 0
	for _, m := range ms {
		if m.Up {
			n++
		}
	}
	return n
}

// resolveLiveGNBIface 把配置口名解析成此刻真实存在且 UP 的接口名。
//
// 顺序（与 resolveDevice / tun_health 同一口径）：
//  1. 配置口名（bundle 的 node.interface）存在且 UP → 直接用（linux 常态）
//  2. 配置名不在/未 UP → 按 overlay IP 反查真实口（darwin utunN / windows P2PNet）
//
// 都找不到返回空 —— 宁缺不猜，让上层走 downProbeFallback 报「期望口 + down」。
func resolveLiveGNBIface(configured, overlayIP string) string {
	if configured != "" {
		if iface, err := net.InterfaceByName(configured); err == nil && iface.Flags&net.FlagUp != 0 {
			return configured
		}
	}
	if overlayIP == "" {
		return ""
	}
	name := ifaceWithAddr(overlayIP)
	if name == "" {
		return ""
	}
	if iface, err := net.InterfaceByName(name); err == nil && iface.Flags&net.FlagUp != 0 {
		return name
	}
	return ""
}

// detectGNBInterface 取 gnb 的接口名，并用标准库确认它真的存在且 UP。
//
// 为什么从 bundle 取而不是问 gnb_ctl：`gnb_ctl -b … -c -s` 的输出里
// **没有接口名**（只有 conf_dir / node_num / wan*_port 与每个 node 的 tun_ipv4），
// 而读 ctl block 又要 root。bundle 的 node.interface 是后端侧唯一权威
// （= node_configs.config.ifname，见 domain.BundleEnvelope.TunDevice），
// 也正是我们渲染进 node.conf 的那个值，读它不需要任何特权。
//
// 存在性与 UP 用 net.InterfaceByName 判 —— 标准库、跨平台、不 exec、不要 root

// ⚠️ 配置口名 ≠ 真实口名：darwin/gnb 在 tun_alloc 之后用 UTUN_OPT_IFNAME 把
// ifname 覆盖成 utunN（gnb_drv_darwin.c:249-252），windows/wintun 是 P2PNet。
// 只查配置名会永远查不到 → probeGNB 报 up:false → 心跳 status=down →
// 后端 areAllVpnInterfacesDown 标离线并跳过 node_monitor，GUI 设备页无状态。
// 与 node_status / tun_health / resolveDevice 同一口径：配置名不在时按
// overlay IP 反查真实口（ifaceWithAddr）。
func detectGNBInterface() (string, []string) {
	ifname := gnbIfnameFromBundle()
	if ifname == "" {
		return "", nil
	}
	overlay := overlayFromRouteConf(filepath.Join(gnbConfDir(), "route.conf"))
	ifname = resolveLiveGNBIface(ifname, overlay)
	if ifname == "" {
		return "", nil
	}
	iface, err := net.InterfaceByName(ifname)
	if err != nil || iface.Flags&net.FlagUp == 0 {
		return "", nil
	}
	var addrs []string
	if as, err := iface.Addrs(); err == nil {
		for _, a := range as {
			// 只要 IPv4：后端的 vpn_interfaces.*.ip 是单个字符串，
			// 而 gnb 的 tun 会同时挂 64:ff9b:: 前缀的 v6 与 fe80:: 链路本地
			if s := a.String(); !strings.Contains(s, ":") {
				addrs = append(addrs, s)
			}
		}
	}

	return ifname, addrs
}

// gnbIfnameFromBundle 从 $MYNET_HOME/var/bundle.json 取 gnb 的接口名。
//
// 与投影/路由同一解析（env.TunDevice，权威=node.interface），**不再优先读
// gnb.options.ifname**：三处读两个字段的话，后端一旦只发权威字段，这里就会报
// 「没有接口」而 apply 那边照着新名字装 —— 展示与事实分叉比展示缺失更坏。
// 解析失败时返回空（宁可这一项不报，也不报一个猜出来的名字）。
func gnbIfnameFromBundle() string {
	env, err := loadBundleEnvelope()
	if err != nil || env.Gnb == nil {
		return ""
	}
	name, derr := env.TunDevice()
	if derr != nil {
		return ""
	}

	return name
}

// projectPeers 把 driver 的 peer 列表投影成统一视图。
//
// 字段名刻意不含驱动原生术语（B4 红线：业务对象不得含驱动术语）——
// 这里是 Peers / PeersUp / Addrs，不是 AllowedIPs / LatestHandshake。
// `driver=` 用于标识来源，是允许的（与 Envelope 一致）。
func projectPeers(drv, iface string, peers []*domain.VPNPeer) VPNDriverMetrics {
	m := VPNDriverMetrics{Driver: drv, Interface: iface, Up: true}
	seen := make(map[string]bool, len(peers)*2)
	for _, p := range peers {
		if p == nil || p.IsLocal {
			continue // 本机自己不算 peer，否则 Peers 恒多 1
		}
		m.Peers++
		if drv == "gnb" && p.NodeID > 0 {
			row := domain.PeerSnapshot{PeerID: p.NodeID, ConnType: "offline", Rx: p.RxBytes, Tx: p.TxBytes}
			if p.IsOnline() && !p.LastSeen.IsZero() {
				row.ConnType, row.Latency, row.Seen = p.ConnectionType, p.LatencyMs, p.LastSeen.Unix()
			}
			m.PeersStatus = append(m.PeersStatus, row)
		}
		if p.IsOnline() {
			m.PeersUp++
		}
		m.RxBytes += p.RxBytes
		m.TxBytes += p.TxBytes
		for _, a := range []string{p.VirtualIP, p.VirtualIP6} {
			if a != "" && !seen[a] {
				seen[a] = true
				m.Addrs = append(m.Addrs, a)
			}
		}
	}
	return m
}
