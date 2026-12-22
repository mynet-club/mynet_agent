package mynet

// L6 代理分流落地（主线⑦）。
//
// 输入是 bundle.network.proxy（domain.ProxyPolicy，后端已解算好 Region×Policy），
// 输出是系统命令计划。驱动无关：gnb0 / wg0 一视同仁。
//
// 旧线（spec/proxy.md）的完整语义保留在此，但**不再往 route.conf 灌海量 /8**——
// 未登记目的地兜底由 gnb proxy.conf 的 `proxy on` 负责；这里只做 OS 策略路由 + IP 集合 + DNS。

import (
	"fmt"
	"os"
	"strings"

	"github.com/mynet-club/mynet_agent/shared"
	"github.com/mynet-club/mynet_agent/shared/domain"
)

// ProxyRuntime 代理落地所需的运行时上下文（接口名等）。
// Device 用逻辑名，执行期由 resolveDevice 纠正（utunN / P2PNet）。
//
// 同机（消费者=入口）必须防自环（proxy-split.md §1.0）：
// 隧道自身 UDP / 出口物理 endpoint 绝不能被 mark 进 table。
type ProxyRuntime struct {
	retireSources bool
	SourceACL     *domain.SourceACL `json:"source_acl,omitempty"`
	SourceNodes   map[string]string `json:"source_nodes,omitempty"`
	TunDevice     string            // 逻辑隧道口，如 gnb_tun
	ExitVia       string            // 出口 peer VIP，策略路由 default via
	// ExitEndpoint 出口对端的**物理** endpoint IP（可选）。
	// 非空时钉物理口，防止被策略路由卷回隧道。
	ExitEndpoint string
	// TunnelLocalPort 本机隧道 UDP 监听端口（gnb）。豁免该源端口出站。
	TunnelLocalPort int
	LANBridge       string // 可选，LAN 透明接入时的桥（br-lan）
	WANDevice       string // 可选，物理出口（网关 /32 修复）
	WANGateway      string // 可选，WAN 网关 IP
	IPSetFile       string // CIDR 列表文件路径（chinaip/interip）
}

// proxyPrio 策略路由优先级（旧线 31800）。
const proxyPrio = 31800

// ProxyApplyPlan 代理分流写入计划（挂进 ApplyPlan.Proxy）。
type ProxyApplyPlan struct {
	Policy  *domain.ProxyPolicy `json:"policy,omitempty"`
	Runtime ProxyRuntime        `json:"runtime"`
}

// planProxy 从 NetworkIntent.Proxy + 运行时上下文生成计划。
func planProxy(p *domain.ProxyPolicy, rt ProxyRuntime) *ProxyApplyPlan {
	if p == nil || !p.Enabled {
		return nil
	}
	return &ProxyApplyPlan{Policy: p, Runtime: rt}
}

// proxyClientCmds client/both 侧：IP 集合 + 策略路由 + mangle 打标 + WAN 修复。
// 纯函数，便于断言命令形状（D2：不测 fixture skip，测真生成结果）。
func proxyClientCmds(snap *shared.SystemSnapshot, p *domain.ProxyPolicy, rt ProxyRuntime) []routeCmd {
	if !p.IsClientLike() || isPCProxyForm(snap) {
		return nil
	}
	fw := p.EffectiveFwmark()
	table := p.EffectiveTable()
	dev := rt.TunDevice
	var cmds []routeCmd

	// 0) ensure 表/链 → 再 flush 链上规则 —— 幂等的地基：`nft add rule` 允许同规则多份，
	//    只 add 不删则重复 apply 会堆积；而本机 nft 不支持按 spec 删规则（只认 handle），
	//    所以整链 flush 是干净的收敛法。表是**自建**的，不会碰到别人的规则。
	//    ⚠️ 只能 `flush chain`，**不能 `flush table`** —— 后者会把本表的 **set 元素一起清掉**
	//    （2026-10-11 .182 实测：集合 17789 → 0），而集合由列表步骤灌好，必须留着。
	//    ⚠️ ensure 必须在 flush 之前：`nft -f` 批是原子的，flush 一条还不存在的链会让
	//    整批失败（首跑实测：flush 先于 add table → 批加载 exit 1）。add table/chain
	//    幂等（重复 add 退出码 0），首跑/重跑同序安全。
	if snap.Capabilities["nft"] {
		cmds = append(cmds,
			routeCmd{argv: []string{"nft", "add", "table", FirewallNatFamily, FirewallProxyTable}, optional: true},
			routeCmd{argv: []string{"nft", "add", "chain", FirewallNatFamily, FirewallProxyTable, ProxyChainMark,
				"{ type filter hook prerouting priority -150; }"}, optional: true},
		)
		for _, ch := range []string{"PREROUTING"} {
			cmds = append(cmds, routeCmd{
				argv: []string{"nft", "flush", "chain", FirewallNatFamily, FirewallProxyTable, ch}, optional: true})
		}
	}

	// 1) IP 集合：nft 优先，ipset 兜底
	cmds = append(cmds, proxyIPSetCmds(snap, p, rt, fw)...)

	// 1.5) 同机自环豁免（T17）：必须在打标之前
	cmds = append(cmds, proxySelfExemptCmds(snap, rt)...)

	// 2) 策略路由表：default via exit dev tun table N
	// Linux：ip route replace（支持 table）；macOS/BSD：route 方言（无 table 概念）
	if !preferBSDNetTools(snap) {
		if rt.ExitVia != "" {
			cmds = append(cmds, routeCmd{argv: []string{
				// onlink：tun 的对端不是 on-link 网关，不带 onlink 会 "Nexthop has
				// invalid gateway"（2026-10-11 .182 实测）。旧 Lua 用 nexthop 多路径形式，
				// 等价效果；单一出口时 onlink 更小。
				"ip", "route", "replace", "default", "via", rt.ExitVia, "dev", dev, "table", fmt.Sprintf("%d", table), "onlink",
			}})
		} else {
			cmds = append(cmds, routeCmd{argv: []string{
				"ip", "route", "replace", "default", "dev", dev, "table", fmt.Sprintf("%d", table),
			}})
		}
	} else {
		// BSD/macOS 没有策略路由表，Linux 的 fwmark+table 语义在这里**没有对应物**。
		// 历史事故：这里曾发 `route -n delete -net default` + add 到隧道 —— BSD route
		// 删 default 不带网关会删掉**全部** IPv4 默认路由（含物理网关），随后 add 经
		// 隧道 VIP 失败即成黑洞：「装完/同步后系统默认路由被干掉」的根因。
		// 契约（181 裁定）：mac 的分流只靠 DNS/域名清单把命中项 /32 钉进隧道
		// （下面 ForeignDNS 步 + dns-split），**绝不触碰主表 default**。
		cmds = append(cmds, routeCmd{
			argv:     []string{"true"},
			optional: true,
			note:     "macOS/BSD 无策略表：不改主表默认路由，分流靠 DNS/域名清单 /32 钉隧道",
		})
	}

	// 3) ip rule: fwmark → table（Linux 独有）
	if preferBSDNetTools(snap) {
		cmds = append(cmds, routeCmd{
			argv:     []string{"true"},
			optional: true,
			note:     "macOS/BSD 无 fwmark 策略路由，代理分流靠 DNS/域名清单",
		})
	} else {
		cmds = append(cmds,
			routeCmd{argv: []string{
				"ip", "rule", "del", "fwmark", fmt.Sprintf("%#x", fw), "lookup", fmt.Sprintf("%d", table),
			}, optional: true},
			routeCmd{argv: []string{
				"ip", "rule", "add", "fwmark", fmt.Sprintf("%#x", fw), "lookup", fmt.Sprintf("%d", table), "prio", fmt.Sprintf("%d", proxyPrio),
			}},
		)
	}

	// 4) WAN 网关 /32 修复：防隧道 /24 盖住物理直连
	if rt.WANGateway != "" && rt.WANDevice != "" {
		cmds = append(cmds, routeCmds(snap, RouteOp{
			Action: "replace", Destination: rt.WANGateway + "/32", Device: rt.WANDevice,
		})...)
	}

	// 5) mangle 打标（Linux nft/iptables；macOS 无 —— 由 proxyMarkCmds 自己判）
	cmds = append(cmds, proxyMarkCmds(snap, p, rt, fw)...)

	// 6) 国外 DNS /32 主表钉扎已**下线**（2026-10-11 裁决：节点自身直连）。
	// 历史行为：把 8.8.8.8/32 等写进主表 → 连**节点自身**发往这些 DNS 的流量也被
	// 送进隧道（节点自己代理自己），且 D:上游 ISP 污染 vs. 自代理 的取舍已裁定为后者。
	// 外部 DNS 都在 nft 白名单集合内，转发的客户端流量靠打标 → table <EffectiveTable()>
	// 照旧进隧道；主表不再钉扎。存量由 proxyCleanupCmds 摘除。

	return cmds
}

// proxyIPSetCmds 创建/加载 IP 集合。
// MATCH_MODE=normal：命中 → mark；inverted：未命中 → mark（由 mark 规则体现）。
func proxyIPSetCmds(snap *shared.SystemSnapshot, p *domain.ProxyPolicy, rt ProxyRuntime, fw int) []routeCmd {
	if rt.IPSetFile == "" {
		return nil
	}
	if snap.Capabilities["nft"] {
		return []routeCmd{
			// 自建单表：集合与打标规则**同表**（nft 的 @set 只能引用同表集合 ——
			// 旧版把集合放 `ip mynet_proxy`、规则放 `ip mangle`，跨表引用天然不生效）。
			{argv: []string{"nft", "add", "table", FirewallNatFamily, FirewallProxyTable}, optional: true},
			{argv: []string{"nft", "add", "set", FirewallNatFamily, FirewallProxyTable, "mynet_proxy",
				"{ type ipv4_addr; flags interval; }"}, optional: true},
			// ⚠️ 这里**不能**放 `nft flush set`「占位」：它是真跑的，会把列表步骤刚灌进去的
			// 元素清成 0（2026-10-11 .182 实测：17789 → 0）。元素的清空+重灌由列表步骤的
			// nft 片段负责（`flush set` + `add element`，见 WriteNftSetFragment）。
		}
	}
	if snap.Capabilities["iptables"] {
		return []routeCmd{
			{argv: []string{"ipset", "create", "mynet_proxy", "hash:net", "-exist"}},
			{argv: []string{"ipset", "flush", "mynet_proxy"}, optional: true},
		}
	}
	return nil
}

// proxyMarkCmds 打 fwmark：PREROUTING（LAN 转发）+ OUTPUT（本机 App，同机形态）。
// nftRule 一条 nft 规则的 argv。
//
// 幂等由 apply 开头的 **`nft flush chain ip mynet_proxy <chain>`** 保证（只清链上的
// 打标规则、再按序重加）。**绝不能改成 `nft flush table`**：那会连本表的 set 元素
// 一起清掉（2026-10-11 .182 实测 17789 → 0），集合由列表步骤灌好，必须留着 ——
// 这条见 proxy_apply.go 开头第 0 步的告警，两处注释须同口径。
//
// **不能**用 `nft delete rule <spec>`：本机 nft 版本只认 handle，按 spec
// 删会报 "unexpected …, expecting handle"（2026-10-11 .182 实测）。
func nftRule(spec []string) []routeCmd {
	return []routeCmd{{argv: append([]string{"nft", "add", "rule"}, spec...)}}
}

// 历史教训：只写 PREROUTING 时，消费者=入口的 PC 上**本机流量根本不会被标记**。
// 同机自环见 proxySelfExemptCmds —— 隧道自身包必须先豁免再谈打标。
func proxyMarkCmds(snap *shared.SystemSnapshot, p *domain.ProxyPolicy, rt ProxyRuntime, fw int) []routeCmd {
	if p.Split == nil {
		return nil
	}
	inverted := p.Split.MatchMode == domain.ProxyMatchInverted
	fwHex := fmt.Sprintf("%#x", fw)

	if snap.Capabilities["nft"] {
		cmds := []routeCmd{
			// 表/集合由 proxyIPSetCmds（第 1 步）建；这里再兜一次，已存在即跳过。
			// ⚠️ 集合必须兜：打标规则**无条件**引用 @mynet_proxy 与强制集合，没有列表文件时
			// IPSetSetCmds 不建集合 → add rule 失败、apply 整条废掉
			// （2026-10-12 .178 首装实证）。空集 = 无命中，是合法状态。
			{argv: []string{"nft", "add", "table", FirewallNatFamily, FirewallProxyTable}, optional: true},
			{argv: []string{"nft", "add", "set", FirewallNatFamily, FirewallProxyTable, ProxySetBaseline,
				"{ type ipv4_addr; flags interval; }"}, optional: true},
			{argv: []string{"nft", "add", "set", FirewallNatFamily, FirewallProxyTable, ProxySetForceDirect,
				"{ type ipv4_addr; flags interval; }"}, optional: true},
			{argv: []string{"nft", "add", "set", FirewallNatFamily, FirewallProxyTable, ProxySetForceDirectDyn,
				fmt.Sprintf("{ type ipv4_addr; flags timeout; timeout %s; }", ProxyForceDynTimeout)}, optional: true},
			{argv: []string{"nft", "add", "set", FirewallNatFamily, FirewallProxyTable, ProxySetForceProxy,
				"{ type ipv4_addr; flags interval; }"}, optional: true},
			{argv: []string{"nft", "add", "set", FirewallNatFamily, FirewallProxyTable, ProxySetForceProxyDyn,
				fmt.Sprintf("{ type ipv4_addr; flags timeout; timeout %s; }", ProxyForceDynTimeout)}, optional: true},
			// ⚠️ **只挂 PREROUTING**（转发流量 = LAN 客户端）。**不挂 OUTPUT**：
			// Linux（含 OpenWrt）下本地发出包的 FIB 查找发生在 OUTPUT hook **之前**，
			// OUTPUT 里 `meta mark set` 改不了这一包的路由 —— 「代理由口机自身」既违铁律
			// 又技术上不成立（2026-10-11 真机实证：强制走隧道成功、打标路径本地必然失败）。
			{argv: []string{"nft", "add", "chain", FirewallNatFamily, FirewallProxyTable, ProxyChainMark,
				"{ type filter hook prerouting priority -150; }"}, optional: true},
		}
		if sourceActive(snap, p, rt) {
			return append(cmds, sourceNftRules(p, rt, true)...)
		}
		if rt.retireSources {
			cmds = append(cmds, sourceNftRules(p, rt, false)...)
		}
		// LAN 回包不重打 mark（防路由回环）
		if rt.LANBridge != "" {
			cmds = append(cmds, nftRule([]string{FirewallNatFamily, FirewallProxyTable, ProxyChainMark,
				"iifname", rt.TunDevice, "ct", "state", "established,related", "return"})...)
		}
		// 三层判定顺序（命中即 return，拿掉强制规则后自动穿透回第 3 层默认智能底表）：
		//   1. 强制直连（静态 CIDR + 动态强制域名）→ return（不打标，走主表）
		//   2. 强制代理（静态 CIDR + 动态强制域名）→ mark + return（走策略路由表）
		//   3. 默认智能底表（@mynet_proxy，按 normal/inverted 匹配）
		cmds = append(cmds, nftRule([]string{FirewallNatFamily, FirewallProxyTable, ProxyChainMark,
			"ip", "daddr", "@" + ProxySetForceDirect, "counter", "return"})...)
		cmds = append(cmds, nftRule([]string{FirewallNatFamily, FirewallProxyTable, ProxyChainMark,
			"ip", "daddr", "@" + ProxySetForceDirectDyn, "counter", "return"})...)
		cmds = append(cmds, nftRule([]string{FirewallNatFamily, FirewallProxyTable, ProxyChainMark,
			"ip", "daddr", "@" + ProxySetForceProxy, "meta", "mark", "set", fwHex, "counter", "return"})...)
		cmds = append(cmds, nftRule([]string{FirewallNatFamily, FirewallProxyTable, ProxyChainMark,
			"ip", "daddr", "@" + ProxySetForceProxyDyn, "meta", "mark", "set", fwHex, "counter", "return"})...)
		markSpec := func(daddrExpr string) []string {
			if inverted {
				return []string{FirewallNatFamily, FirewallProxyTable, ProxyChainMark, "ip", "daddr", "!=", daddrExpr,
					"meta", "mark", "set", fwHex, "counter"}
			}
			return []string{FirewallNatFamily, FirewallProxyTable, ProxyChainMark, "ip", "daddr", daddrExpr,
				"meta", "mark", "set", fwHex, "counter"}
		}
		cmds = append(cmds, nftRule(markSpec("@"+ProxySetBaseline))...)
		return cmds
	}

	if snap.Capabilities["iptables"] {
		// 集合同理兜一次（见 nft 分支注释）：--match-set 引用不存在的集合会整条失败
		cmds := []routeCmd{{argv: []string{"ipset", "create", "mynet_proxy", "hash:net", "-exist"}}}
		// ⚠️ 否定词 `!` 必须紧贴 `--match-set`（`-m set ! --match-set …`）。
		// 放在 `-m set` 之前（`! -m set …`）被 iptables-legacy 1.8.9 直接拒：
		// "unexpected ! flag before --match"（2026-10-30 L3 legacy 实测）。
		setMatch := []string{"-m", "set"}
		if inverted {
			setMatch = append(setMatch, "!")
		}
		setMatch = append(setMatch, "--match-set", "mynet_proxy", "dst")
		jump := []string{"-j", "MARK", "--set-mark", fwHex}
		argv := []string{"iptables", "-t", "mangle", "-A", "PREROUTING"}
		argv = append(argv, setMatch...)
		argv = append(argv, jump...)
		return append(cmds, routeCmd{argv: argv})
	}
	return nil
}

// proxySelfExemptCmds 同机自环豁免（proxy-split.md §1.0 / T17）。
//
// 必须在打标/策略路由生效**前**装好，否则 gnb UDP 会被卷进 table 200 → 自环。
func proxySelfExemptCmds(snap *shared.SystemSnapshot, rt ProxyRuntime) []routeCmd {
	var cmds []routeCmd

	// 1) 出口物理 endpoint 钉物理口（主表 /32），高于策略路由
	if rt.ExitEndpoint != "" && rt.WANDevice != "" {
		gw := rt.WANGateway
		if gw != "" {
			cmds = append(cmds, routeCmd{argv: []string{
				"ip", "route", "replace", rt.ExitEndpoint + "/32", "via", gw, "dev", rt.WANDevice,
			}, optional: true})
		} else {
			cmds = append(cmds, routeCmd{argv: []string{
				"ip", "route", "replace", rt.ExitEndpoint + "/32", "dev", rt.WANDevice,
			}, optional: true})
		}
	}

	// 2) 已删除：原「本机隧道 UDP 出站不打标（OUTPUT return）」豁免。
	//    既然不再挂 OUTPUT 打标（见 proxyMarkCmds：本机自身不可代理是铁律），
	//    OUTPUT 链就没有可豁免的对象了；出口物理 endpoint 的 /32 钉扎（上面第 1 步）保留。
	return cmds
}

// proxyServerCmds server/both 侧：IP 转发 + MASQUERADE + FORWARD。
func proxyServerCmds(snap *shared.SystemSnapshot, p *domain.ProxyPolicy, rt ProxyRuntime) []routeCmd {
	if !p.IsServerLike() {
		return nil
	}
	if snap == nil || snap.OS == "darwin" || snap.OS == "windows" || snap.OS == "freebsd" || snap.OS == "openbsd" || snap.OS == "netbsd" {
		return nil
	}
	// NAT/ACL 由 executeApply 的专表事务统一安装，不能再追加到共享链。
	return []routeCmd{{argv: []string{"sysctl", "-w", "net.ipv4.ip_forward=1"}}}
}

// proxyDNSCmds DNS 策略。redirect/resolv 在此；split 写 dnsmasq（单独文件，reload）。
func proxyDNSCmds(p *domain.ProxyPolicy, rt ProxyRuntime) []routeCmd {
	if p.DNS == nil || p.DNS.Mode == "" || p.DNS.Mode == "none" {
		return nil
	}
	switch p.DNS.Mode {
	case "redirect":
		target := p.DNS.RedirectTarget
		if target == "" {
			return nil
		}
		// DNAT :53 → peer:53。
		// 落 **自有表 ip mynet_proxy / dns-redirect**，不写 `ip nat`：那张表归
		// iptables-nft / ufw 管，`iptables-restore` 整表恢复会把规则冲掉（2026-10-16 实测）。
		// 先 flush 本链再加（幂等）—— 本链只归本组，不会碰到分类器那条 PREROUTING。
		return []routeCmd{
			{argv: []string{"nft", "add", "table", FirewallNatFamily, FirewallProxyTable}, optional: true},
			{argv: []string{"nft", "add", "chain", FirewallNatFamily, FirewallProxyTable, ProxyChainDNSRedirect,
				"{ type nat hook prerouting priority -100; }"}, optional: true},
			{argv: []string{"nft", "flush", "chain", FirewallNatFamily, FirewallProxyTable, ProxyChainDNSRedirect}, optional: true},
			{argv: []string{"nft", "add", "rule", FirewallNatFamily, FirewallProxyTable, ProxyChainDNSRedirect,
				"udp", "dport", "53", "dnat", "to", target + ":53"}},
		}
	case "resolv":
		// 写 resolv.conf 由执行器做（文件写入不是 argv）；此处只报意图
		if p.DNS.Server == "" {
			return nil
		}
		return []routeCmd{{
			argv: []string{mynetBinPath(), "proxy", "resolv", p.DNS.Server},
		}}
	case "split":
		// dnsmasq 分流：domestic 默认上游 + 国外域名走 Server
		// 完整 dns_split 见 proxy_dnssplit.go；这里给 reload 入口
		return []routeCmd{{
			argv: []string{mynetBinPath(), "proxy", "dns-split",
				strings.Join(p.DNS.DomesticServers, ","), p.DNS.Server},
		}}
	}
	return nil
}

// mynetBinPath mynet 可执行文件绝对路径（apply 内部 exec 用）。
// 裸 "mynet" 依赖 PATH —— 服务环境/最小 PATH 下会 not found（macOS 实测）。
func mynetBinPath() string {
	if v := os.Getenv("MYNET_BIN"); v != "" {
		return v
	}
	if exe, err := os.Executable(); err == nil {
		return exe
	}
	return "mynet"
}

// proxyAllCmds 一次拼齐 client+server+dns+hijack+bypass（apply 用）。
func proxyAllCmds(snap *shared.SystemSnapshot, p *domain.ProxyPolicy, rt ProxyRuntime) []routeCmd {
	var cmds []routeCmd
	if isPCProxyForm(snap) {
		return proxyServerCmds(snap, p, rt)
	}
	cmds = append(cmds, proxyClientCmds(snap, p, rt)...)
	cmds = append(cmds, proxyServerCmds(snap, p, rt)...)
	cmds = append(cmds, proxyDNSCmds(p, rt)...)
	// DNS 强劫持（proxy-split.md §4）：把 :53 收到本地解析器
	if p.DNS != nil && p.DNS.Hijack != "" {
		cmds = append(cmds, DNSHijackCmds(snap, DNSHijackRuntime{
			Scope:     p.DNS.Hijack,
			LANBridge: rt.LANBridge,
		})...)
	}
	// T16 兜底：DoH/853 + 全量进隧道
	cmds = append(cmds, ProxyAllBypassCmds(snap, p, rt)...)
	return cmds
}

// proxyCleanupCmds 禁用时的清理（stop/disable）。del 均 optional。
func proxyCleanupCmds(snap *shared.SystemSnapshot, p *domain.ProxyPolicy, rt ProxyRuntime) []routeCmd {
	if p == nil || isPCProxyForm(snap) {
		return nil
	}
	var cmds []routeCmd
	// 干净 DNS /32 摘除（历史主表钉扎已下线，存量必须清干净）：用清理超集
	// （内置 ∪ 缓存），清单缩小也不留残钉；与钉入路径同一清单来源（合一）。
	// 方言对称（历史上这里是 linux-only 死代码，禁用后 mac/win 的钉扎永久残留）。
	for _, ip := range cleanDNSCleanupList() {
		for _, c := range routeCmds(snap, RouteOp{
			Action: "del", Destination: ip + "/32", Device: rt.TunDevice,
		}) {
			c.optional = true // 清理幂等：没装过 / 已失效都不算失败
			cmds = append(cmds, c)
		}
	}
	if preferBSDNetTools(snap) || (snap != nil && snap.OS == "windows") {
		return cmds
	}
	fw := p.EffectiveFwmark()
	table := p.EffectiveTable()
	cmds = append(cmds,
		routeCmd{argv: []string{"ip", "rule", "del", "fwmark", fmt.Sprintf("%#x", fw), "lookup", fmt.Sprintf("%d", table)}, optional: true},
		routeCmd{argv: []string{"ip", "route", "flush", "table", fmt.Sprintf("%d", table)}, optional: true},
	)
	return cmds
}

// ── T16：兜底与防绕过 ─────────────────────────────────────────

// DoH 处理模式。
const (
	DoHModeAllow  = "allow"
	DoHModeBlock  = "block"  // 丢弃 DoH/DoT，逼回 :53 劫持
	DoHModeTunnel = "tunnel" // 已知 DoH/DoT 端点钉进隧道
)

// WellKnownDoHIPs 常见 DoH/公共 DNS 端点 IP（853/443 加密 DNS）。
// tunnel 模式下钉进隧道；block 模式下拦 853 + 已知 DoH IP:443。
var WellKnownDoHIPs = []string{
	"8.8.8.8", "8.8.4.4",
	"1.1.1.1", "1.0.0.1",
	"9.9.9.9", "149.112.112.112",
	"208.67.222.222", "208.67.220.220",
}

// FullTunnelCmds 全量进隧道：默认路由/主表指向隧道（保留 WAN /32 修复）。
//
// ⚠️ 仅 Linux（iproute2）：BSD/macOS 下全量隧道等于把主表 default 换到 utun
// （见 proxyClientCmds 的事故记录），而 mac 的分流契约根本不改 default，
// 所以 BSD 快照直接返回空。
func FullTunnelCmds(snap *shared.SystemSnapshot, rt ProxyRuntime, table int) []routeCmd {
	if preferBSDNetTools(snap) {
		return nil
	}
	if table <= 0 {
		table = domain.DefaultProxyTable
	}
	dev := rt.TunDevice
	cmds := []routeCmd{
		// 已有 policy table 时，再把主表默认也指向隧道（可选模式）
		{argv: []string{"ip", "route", "replace", "default", "dev", dev}},
	}
	if rt.WANGateway != "" && rt.WANDevice != "" {
		cmds = append(cmds, routeCmd{argv: []string{
			"ip", "route", "replace", rt.WANGateway + "/32", "dev", rt.WANDevice,
		}, optional: true})
	}
	return cmds
}

// DoHBypassCmds 加密 DNS 旁路处理。
func DoHBypassCmds(snap *shared.SystemSnapshot, mode string, rt ProxyRuntime) []routeCmd {
	switch mode {
	case DoHModeBlock:
		return dohBlockCmds(snap)
	case DoHModeTunnel:
		return dohTunnelCmds(rt)
	default:
		return nil
	}
}

func dohBlockCmds(snap *shared.SystemSnapshot) []routeCmd {
	var cmds []routeCmd
	if snap.Capabilities["nft"] {
		// 落 **自有表 ip mynet_proxy**（doh-input / doh-forward），不写 `ip filter`：
		// 那张表归 iptables-nft / ufw 管，`iptables-restore` 整表恢复会冲掉。
		// 两条链各自 flush 后重加（幂等，只动本组）。
		for _, ch := range []string{ProxyChainDohInput, ProxyChainDohForward} {
			cmds = append(cmds,
				routeCmd{argv: []string{"nft", "add", "table", FirewallNatFamily, FirewallProxyTable}, optional: true},
				routeCmd{argv: []string{"nft", "add", "chain", FirewallNatFamily, FirewallProxyTable, ch,
					"{ type filter hook " + map[string]string{ProxyChainDohInput: "input", ProxyChainDohForward: "forward"}[ch] + " priority 0; }"}, optional: true},
				routeCmd{argv: []string{"nft", "flush", "chain", FirewallNatFamily, FirewallProxyTable, ch}, optional: true},
			)
		}
		// DoT :853
		cmds = append(cmds,
			routeCmd{argv: []string{"nft", "add", "rule", FirewallNatFamily, FirewallProxyTable, ProxyChainDohInput,
				"tcp", "dport", "853", "drop"}},
			routeCmd{argv: []string{"nft", "add", "rule", FirewallNatFamily, FirewallProxyTable, ProxyChainDohForward,
				"tcp", "dport", "853", "drop"}},
			// 已知 DoH IP 的 443（不能全丢 443，会断网）
		)
		for _, ip := range WellKnownDoHIPs {
			cmds = append(cmds, routeCmd{argv: []string{
				"nft", "add", "rule", FirewallNatFamily, FirewallProxyTable, ProxyChainDohInput,
				"ip", "daddr", ip, "tcp", "dport", "443", "drop",
			}, optional: true})
		}
		return cmds
	}
	if snap.Capabilities["iptables"] {
		// 幂等：规则进**自有链**（-N 已存在跳过 + -F + 重加），共享链只留一条守卫跳转。
		// 纯 `-A INPUT` 会随每次 apply 堆规则（2026-10-17 实测 2→4→6）。
		cmds = append(cmds, IptOwnChainCmds("", IPTablesChainDohIn)...)
		cmds = append(cmds, IptOwnChainCmds("", IPTablesChainDohFwd)...)
		cmds = append(cmds,
			routeCmd{argv: []string{"iptables", "-A", IPTablesChainDohIn, "-p", "tcp", "--dport", "853", "-j", "DROP"}},
			routeCmd{argv: []string{"iptables", "-A", IPTablesChainDohFwd, "-p", "tcp", "--dport", "853", "-j", "DROP"}},
		)
		for _, ip := range WellKnownDoHIPs {
			cmds = append(cmds, routeCmd{argv: []string{
				"iptables", "-A", IPTablesChainDohIn, "-p", "tcp", "-d", ip, "--dport", "443", "-j", "DROP",
			}, optional: true})
		}
		cmds = append(cmds,
			IptJumpCmd("", "INPUT", IPTablesChainDohIn),
			IptJumpCmd("", "FORWARD", IPTablesChainDohFwd),
		)
		return cmds
	}
	return nil
}

func dohTunnelCmds(rt ProxyRuntime) []routeCmd {
	dev := rt.TunDevice
	var cmds []routeCmd
	// DoT 853 → 隧道
	cmds = append(cmds, routeCmd{argv: []string{
		"ip", "rule", "add", "fwmark", fmt.Sprintf("%#x", domain.DefaultProxyFwmark),
		"lookup", fmt.Sprintf("%d", domain.DefaultProxyTable), "prio", fmt.Sprintf("%d", proxyPrio+1),
	}, optional: true})
	for _, ip := range WellKnownDoHIPs {
		cmds = append(cmds, routeCmd{argv: []string{
			"ip", "route", "replace", ip + "/32", "dev", dev,
		}})
	}
	return cmds
}

// ProxyAllBypassCmds T16 组合：foreign dns /32 + DoH + full tunnel。
func ProxyAllBypassCmds(snap *shared.SystemSnapshot, p *domain.ProxyPolicy, rt ProxyRuntime) []routeCmd {
	if p == nil || !p.Enabled {
		return nil
	}
	var cmds []routeCmd
	// 干净 DNS /32 主表钉扎已下线（见 proxyClientCmds 第 6 步裁决），此处无涉
	cmds = append(cmds, DoHBypassCmds(snap, p.DoHMode, rt)...)
	if p.FullTunnel {
		cmds = append(cmds, FullTunnelCmds(snap, rt, p.EffectiveTable())...)
	}
	return cmds
}

// ── T11：出口准入（对谁开放的执行侧）────────────────────────

// ProxyACLCmds 出口侧只放行 AllowedCIDRs（overlay 来源）。
// role=server/both 时生效；allowlist 无 CIDR 则不装（只靠云端业务授权）。
// 出口 ACL 与 NAT 使用 syncProxyExitFirewall 原子替换，不再独立追加共享链。
