package mynet

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/shared"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/logger"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// ApplyPlan 是 L6 写入计划：只含系统网络语义，不含驱动原生语法。
// 跨驱动互通（A gnb → C 双驱动 → B wg）就是这里的几条 Route，驱动层互不知晓对方。
//
// SSOT（route-apply-unification.md）：OS 路由的数据源是 bundle.network.routes
// （后端从 node_ips 投影），**不是** gnb 的 route.conf —— 后者是 L5 地址宣告，
// 不进内核。平台只分叉 routeCmds 的命令方言，策略全在 executeApply。
type ApplyPlan struct {
	friendEnvelope *domain.BundleEnvelope
	// 保留本节点隧道名，即使撤销后无 Proxy/Routes，也能精确清理出口规则。
	ProxyExitDevice string       `json:"proxy_exit_device,omitempty"`
	LegacyProxyExit bool         `json:"legacy_proxy_exit,omitempty"`
	Routes          []RouteOp    `json:"routes,omitempty"`
	Firewall        []FirewallOp `json:"firewall,omitempty"`
	Interfaces      []IfaceOp    `json:"interfaces,omitempty"`
	// Proxy 代理分流（主线⑦）。非 nil 时 executeApply 追加策略路由/DNS 命令。
	Proxy     *ProxyApplyPlan `json:"proxy,omitempty"`
	ExtraExec []ExecOp        `json:"extra_exec,omitempty"` // 兜底；优先结构化字段
	// LocalAddresses 本机 overlay 地址（如 10.0.0.15/32）。
	// 用途只有一个：bundle 里的 Device 是**逻辑名**（gnb_tun），而 darwin 的 gnb
	// 会拿到内核分配的 utunN（gnb_drv_darwin.c:249-252 把 ifname 覆盖成
	// UTUN_OPT_IFNAME）。执行期用这里的 IP 反查真实接口，否则路由装到
	// 一个不存在的 gnb_tun 上 —— 症状是「隧道起了、IP 有了、ping 全丢」。
	LocalAddresses []string `json:"local_addresses,omitempty"`
	// ProxyOnly 只跑 proxy 段（本地开/关代理用）：跳过 OS 路由/防火墙/接口与钉默认网关。
	// 不是 plan 文件字段（json:"-"），只由 `mynet apply --proxy-only` 在内存里置位。
	ProxyOnly bool `json:"-"`
	// Skipped 因与本体直连网段冲突而未安装的路由。
	// 典型：对端宣告 192.168.0.0/24，而本机 en0 也在 192.168.0.0/24 ——
	// 装进隧道会把本机网关/DNS/局域网一起抢走（实测：MiMo agent 断网）。
	Skipped []SkippedRoute `json:"skipped_routes,omitempty"`
}

type SkippedRoute struct {
	Destination string `json:"destination"`
	Reason      string `json:"reason"`
}

// localConnectedCIDRs 列出本机已连接（非隧道）的 IPv4 网段。
func localConnectedCIDRs() []*net.IPNet {
	var out []*net.IPNet
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		// 隧道口自己不算「本机 LAN」
		if strings.HasPrefix(ifc.Name, "utun") || strings.HasPrefix(ifc.Name, "tun") ||
			strings.HasPrefix(ifc.Name, "wg") || strings.HasPrefix(ifc.Name, "gnb") {
			continue
		}
		addrs, aerr := ifc.Addrs()
		if aerr != nil {
			continue
		}
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil {
				out = append(out, ipnet)
			}
		}
	}
	return out
}

// routeHitsLocalSubnet 目的地是否与本机直连网段重叠（含完全相同或包含关系）。
func routeHitsLocalSubnet(dest string, locals []*net.IPNet) (string, bool) {
	_, dnet, err := net.ParseCIDR(dest)
	if err != nil {
		return "", false
	}
	for _, ln := range locals {
		if ln.Contains(dnet.IP) || dnet.Contains(ln.IP) {
			return ln.String(), true
		}
	}
	return "", false
}

type RouteOp struct {
	Destination string `json:"destination"` // 10.8.0.0/24
	Gateway     string `json:"gateway,omitempty"`
	Device      string `json:"device"` // gnb0 / wg0 —— 对 apply 无差别
	Metric      int    `json:"metric,omitempty"`
	Action      string `json:"action"` // add | replace | del
}

type FirewallOp struct {
	Table   string `json:"table,omitempty"`
	Chain   string `json:"chain,omitempty"`
	Action  string `json:"action"` // ensure-masq | open-port | …（NAT 类只作意图，不在此执行）
	Device  string `json:"device,omitempty"`
	Port    int    `json:"port,omitempty"`
	Proto   string `json:"proto,omitempty"`
	Comment string `json:"comment,omitempty"`
}

type IfaceOp struct {
	Name   string `json:"name"`
	Action string `json:"action"` // up | down
	MTU    int    `json:"mtu,omitempty"`
}

type ExecOp struct {
	// GUARD-OK 逃生舱：仅当结构化字段无法表达时使用；优先改计划结构
	Argv []string `json:"argv"`
}

func readApplyPlan(path string) (*ApplyPlan, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p ApplyPlan
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// routeCmd 是一条待执行的路由命令。optional 表示失败可忽略 ——
// BSD 没有 `ip route replace`，replace 只能「先删后加」，而 delete
// 在路由本来就不存在时会失败，那不是错误。
type routeCmd struct {
	argv     []string
	optional bool
	// note 仅诊断用（如「macOS 跳过 fwmark」），不参与执行
	note string
}

// applyJournal 记录**本轮真的落下去**的操作，用于失败时回滚。
//
// 只收非 dry 的成功 op：dry-run 没动系统，也就没有可回滚的东西。
// 这是「新配置应用失败不得清除旧配置」（MYNET_V1_PLAYBOOK §6）的落点 ——
// 回滚只撤本轮新加的，旧一代的路由/规则原样留在系统里。
type applyJournal struct {
	routes   []RouteOp
	firewall []FirewallOp
	ifaces   []IfaceOp
}

func (j *applyJournal) recordRoute(r RouteOp)       { j.routes = append(j.routes, r) }
func (j *applyJournal) recordFirewall(f FirewallOp) { j.firewall = append(j.firewall, f) }
func (j *applyJournal) recordIface(i IfaceOp)       { j.ifaces = append(j.ifaces, i) }

func (j *applyJournal) empty() bool {
	return len(j.routes) == 0 && len(j.firewall) == 0 && len(j.ifaces) == 0
}

// executeApply 按 system.json 能力选择工具执行。唯一写入入口（F-5）。
//
// 路由三道闸（对齐 openwrt node.lua:clear_routes / route_policy.sh）：
//  1. 滤掉与本机直连网段冲突的条目（防路由劫持）
//  2. **只删自己装的**：replace 的「先删后加」前先查目的地现挂在谁的设备上，
//     不是我们的隧道口就整条跳过 —— 系统直连/别人的静态路由碰都不碰。
//     查的是 FIB 里**前缀完全相等**那条（lookupRouteOwner），不是路由查询结果：
//     隧道路由被清空后默认路由会替任何目的地答一个物理口，那不算别人占有，
//     否则我们自己的路由永远装不回去（见 apply_osroute_unix.go）
//  3. 网关被隧道盖住时才钉回物理口（fix_wan_gateway_route 同款，先查再钉）
func executeApply(snap *shared.SystemSnapshot, plan *ApplyPlan, dry bool) int {
	if snap != nil && snap.OS == runtime.GOOS {
		if _, err := runtimeModeForOS(snap.OS); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	if snap != nil && (snap.OS == "freebsd" || snap.OS == "openbsd" || snap.OS == "netbsd") && !isPCProxyForm(snap) && plan.Proxy != nil {
		fmt.Fprintln(os.Stderr, "BSD gateway proxy requires a PF backend; use pc mode for local acceleration")
		return 1
	}

	if plan.Proxy != nil && sourceActive(snap, plan.Proxy.Policy, plan.Proxy.Runtime) {
		rt := plan.Proxy.Runtime
		rt.TunDevice = resolveDevice(rt.TunDevice, plan.LocalAddresses)
		if err := validateSourceRuntime(snap, plan.Proxy.Policy, rt); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	log := logger.Comp("apply")
	log.Info("apply 开始",
		"routes", len(plan.Routes), "firewall", len(plan.Firewall), "ifaces", len(plan.Interfaces),
		"execs", len(plan.ExtraExec), "dry", dry)
	fail := 0
	var applied applyJournal
	stats := applyRoutes(snap, plan, dry, &applied, localConnectedNets(), lookupRouteOwner, runOp)
	if stats.failed > 0 {
		fail = 1
	}
	if !plan.ProxyOnly {
		if err := pinDefaultGateway(snap, dry); err != nil {
			fmt.Fprintf(os.Stderr, "pin default gateway: %v\n", err)
			log.Warn("钉默认网关失败", "err", err)
			fail = 1
		}
	}
	for _, f := range plan.Firewall {
		argv := firewallArgv(snap, f)
		if len(argv) == 0 {
			fmt.Fprintf(os.Stderr, "firewall %s: 当前 system.json 无可用工具\n", f.Action)
			log.Warn("防火墙无可用工具", "action", f.Action)
			fail = 1
			continue
		}
		if err := runOp(dry, argv); err != nil {
			fmt.Fprintf(os.Stderr, "firewall %s: %v\n", f.Action, err)
			log.Error("防火墙失败", "action", f.Action, "err", err)
			fail = 1
			continue
		}
		if !dry {
			applied.recordFirewall(f)
		}
	}
	for _, i := range plan.Interfaces {
		argv := ifaceArgv(snap, i)
		if err := runOp(dry, argv); err != nil {
			fmt.Fprintf(os.Stderr, "iface %s %s: %v\n", i.Action, i.Name, err)
			log.Error("接口操作失败", "action", i.Action, "name", i.Name, "err", err)
			fail = 1
			continue
		}
		if !dry {
			applied.recordIface(i)
		}
	}
	retiredSources := (plan.Proxy == nil || !plan.Proxy.Policy.IsClientLike()) && !isPCProxyForm(snap) && sourceInstalled(utils.GetMyNetHome())
	if retiredSources {
		if err := retireSourceACL(snap, dry); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	if plan.Proxy != nil {
		// 代理分流（L6）：先取 IP 列表并生成 set 片段，再跑策略路由/DNS
		rt := plan.Proxy.Runtime
		rt.TunDevice = resolveDevice(rt.TunDevice, plan.LocalAddresses)
		rt.retireSources = !isPCProxyForm(snap) && sourceInstalled(utils.GetMyNetHome())
		sourceBatch := sourceActive(snap, plan.Proxy.Policy, rt) || rt.retireSources
		var sourceSet string
		if !retiredSources && !isPCProxyForm(snap) && rt.IPSetFile != "" {
			// 有 ref（云端解算的列表源）才需要先取；**本地回落文件**（随包 proxy_sources）
			// 直接用盘上的，不再要求 ref —— 否则集合为空、打标匹配不到任何目的
			// （2026-10-11 .182 实测：集合 0 条）。
			fetchOK := true
			if ref := proxyIPListRef(plan.Proxy.Policy); ref != nil {
				if _, err := FetchProxyIPList(ref, rt.IPSetFile, nil); err != nil {
					fmt.Fprintf(os.Stderr, "proxy ip list: %v\n", err)
					log.Error("IP 列表获取失败", "err", err)
					fail = 1
					fetchOK = false
				}
			}
			if fetchOK {
				if snap.Capabilities["nft"] {
					if err := WriteNftSetFragment(rt.IPSetFile); err != nil {
						fmt.Fprintf(os.Stderr, "proxy nft fragment: %v\n", err)
						fail = 1
					} else if sourceBatch {
						data, err := os.ReadFile(rt.IPSetFile + ".nft")
						if err != nil {
							fmt.Fprintln(os.Stderr, err)
							fail = 1
						}
						sourceSet = string(data)
					} else if err := PersistProxySetArtifact(utils.GetMyNetHome(), rt.IPSetFile+".nft"); err != nil {
						// 集合不入产物 = 防火墙重启后规则在、集合空 → 分流静默失效
						fmt.Fprintf(os.Stderr, "proxy 集合产物: %v\n", err)
						log.Warn("集合未收进重放产物（重启后可能分流失效）", "err", err)
					}
				} else if snap.Capabilities["iptables"] {
					if err := WriteIPSetRestore(rt.IPSetFile); err != nil {
						fmt.Fprintf(os.Stderr, "proxy ipset restore: %v\n", err)
						fail = 1
					}
				}
				if !sourceBatch {
					for _, c := range LoadIPSetFileCmds(snap, rt.IPSetFile) {
						if err := runOp(dry, c.argv); err != nil {
							if c.optional {
								continue
							}
							fmt.Fprintf(os.Stderr, "proxy load set %v: %v\n", c.argv, err)
							fail = 1
						}
					}
				}
			}
		}
		// P0-b：写 DNS 产物（网关 dnsmasq 接管片段 / 旧版 split / PC resolv）
		if !isPCProxyForm(snap) && plan.Proxy.Policy.DNS != nil && plan.Proxy.Policy.DNS.Gateway != nil {
			gwCfg := plan.Proxy.Policy.DNS.Gateway
			if !dry {
				if gwCfg.EffectiveMode() == domain.GatewayDNSPassthrough {
					// 不接管：清理历史接管片段，保留用户原有 dnsmasq 上游不动
					if derr := RemoveGatewayDnsmasqTakeover(""); derr != nil {
						fmt.Fprintf(os.Stderr, "proxy gateway dns passthrough cleanup: %v\n", derr)
					} else {
						for _, rc := range DNSSplitReloadCmds("") {
							_ = runOp(dry, rc)
						}
					}
				} else {
					// 默认接管：切换 dnsmasq 上游指向 mynet:1953
					if derr := ApplyGatewayDnsmasqTakeover("", gwCfg.EffectiveListenAddr()); derr != nil {
						fmt.Fprintf(os.Stderr, "proxy gateway dns takeover: %v\n", derr)
						fail = 1
					} else {
						for _, rc := range DNSSplitReloadCmds("") {
							_ = runOp(dry, rc)
						}
					}
				}
			}
		} else {
			dnsForm := DNSFormGateway
			if plan.Proxy.Policy.DNS != nil && plan.Proxy.Policy.DNS.Hijack == "local" {
				// 只劫本机时按 PC 形态配上游
				dnsForm = DNSFormPC
			}
			if !isPCProxyForm(snap) && (plan.Proxy.Policy.DomainRules != nil || (plan.Proxy.Policy.DNS != nil && plan.Proxy.Policy.DNS.Hijack != "" && plan.Proxy.Policy.DNS.Hijack != "off")) {
				reloads, derr := ApplyProxyDNSFiles(plan.Proxy.Policy, dnsForm, ProxyDNSConfPath(rt.IPSetFile), "")
				if derr != nil {
					fmt.Fprintf(os.Stderr, "proxy dns files: %v\n", derr)
					fail = 1
				}
				for _, rc := range reloads {
					_ = runOp(dry, rc) // reload 失败不阻断 apply
				}
			}
		}
		// P0-b2：加载强制直连/强制代理静态集合（仅 flush 强制集，不动默认智能底表 @mynet_proxy）
		if !retiredSources && !isPCProxyForm(snap) && snap.Capabilities["nft"] {
			forceSet := NftForceSetFragment(plan.Proxy.Policy.DomainRules)
			if sourceBatch {
				sourceSet = forceSet + sourceSet
			} else if !dry {
				home := utils.GetMyNetHome()
				if err := PersistProxyForceSetArtifact(home, forceSet); err != nil {
					fmt.Fprintf(os.Stderr, "proxy 强制集合产物: %v\n", err)
					fail = 1
				} else if err := runOp(dry, []string{"nft", "-f", FirewallProxyForceSetNftPath(home)}); err != nil {
					fmt.Fprintf(os.Stderr, "proxy force set nft -f: %v\n", err)
					fail = 1
				}
			}
		}
		// P0-c：动态 ipset（DNS 回答钩子写入的文件）增量写入 @mynet_force_proxy_dyn，
		// 绝不污染默认智能底表 @mynet_proxy（inverted 模式下往底表塞 IP 会变成反向直连）。
		if dyn, err := LoadDynamicIPSetFile(DynamicIPSetFilePath("")); err == nil && len(dyn) > 0 && !isPCProxyForm(snap) && !retiredSources {
			if sourceBatch {
				sourceSet += NftDynamicForceElements(ProxySetForceProxyDyn, dyn)
			} else {
				for _, c := range DynamicIPSetCmds(snap, dyn, FirewallProxyTable, ProxySetForceProxyDyn, "") {
					if err := runOp(dry, c.argv); err != nil && !c.optional {
						fail = 1
					}
				}
			}
		}
		// PC 域名与自定义 IP 路由由 dns-hook 会话按需加载/释放，apply 不预解析整表。
		pcmds := proxyAllCmds(snap, plan.Proxy.Policy, rt)
		log.Info("proxy apply", "cmds", len(pcmds),
			"role", plan.Proxy.Policy.Role,
			"match", func() string {
				if plan.Proxy.Policy.Split != nil {
					return plan.Proxy.Policy.Split.MatchMode
				}
				return ""
			}())
		// 规则本体**进产物 + 委托 nft -f**（裁定：firewall 是 L6 的事，Go 只写产物、
		// 系统加载器来装，不 exec `nft add rule`）。其余（ip route / ip rule /
		// iptables 回退 / sysctl / mynet 子命令 / ipset）不在规则本体范畴，照旧执行。
		//
		// ⚠️ 产物只 `flush chain` 不 `flush table`（见 FirewallProxyNftName 注释：
		// proxy 表里有集合元素，清表会连它们一起清掉）。
		if sourceBatch {
			if fail == 0 && !dry {
				if err := checkSourceIngress(rt.SourceACL); err != nil {
					fmt.Fprintln(os.Stderr, err)
					return 1
				}
				if err := applySourceBatch(utils.GetMyNetHome(), sourceSet, pcmds, plan.Proxy.Policy, false); err != nil {
					fmt.Fprintln(os.Stderr, "来源 ACL:", err)
					fail = 1
				}
			}
			pcmds = nil
		} else if batch, rest := SplitNftCmds(pcmds); batch != "" {
			home := utils.GetMyNetHome()
			if !dry {
				if err := WriteFirewallProxyArtifact(home, batch); err != nil {
					fmt.Fprintf(os.Stderr, "proxy 产物写入: %v\n", err)
					log.Error("proxy 产物写入失败", "err", err)
					fail = 1
				} else if err := runOp(dry, []string{"nft", "-f", FirewallProxyNftPath(home)}); err != nil {
					fmt.Fprintf(os.Stderr, "proxy nft -f: %v\n", err)
					log.Error("proxy 规则加载失败", "err", err)
					fail = 1
				}
			}
			pcmds = rest
		}
		for _, c := range pcmds {
			if err := runOp(dry, c.argv); err != nil {
				if c.optional {
					continue
				}
				fmt.Fprintf(os.Stderr, "proxy %v: %v\n", c.argv, err)
				log.Error("proxy 命令失败", "argv", strings.Join(c.argv, " "), "err", err)
				fail = 1
			}
		}
	} else if st, err := LoadProxyState(); !retiredSources && err == nil && st != nil && (st.Local != nil || st.Cloud != nil) && (st.SourceACL == nil || !st.SourceACL.Enabled) {
		// proxy 已禁用，但本机曾管理过它（intent 有记录）：撤销历史钉扎。
		// 不清理的话，禁用后国外 DNS /32 仍指向已消失的隧道 —— 实测症状是
		// 整机 DNS 黑洞。清理命令全部 optional：没装过/已失效属正常。
		var cleanupPolicy domain.ProxyPolicy
		if eff := st.Effective(); eff != nil {
			cleanupPolicy = eff.Policy
		} else if st.Local != nil {
			cleanupPolicy = st.Local.Policy // 停用后仍用原 mark/table 清理。
		}
		tunDev := plan.ProxyExitDevice
		if tunDev == "" {
			for _, r := range plan.Routes {
				if r.Device != "" {
					tunDev = r.Device
					break
				}
			}
		}
		crt := ProxyRuntime{TunDevice: resolveDevice(tunDev, plan.LocalAddresses)}
		cleanup := proxyCleanupCmds(snap, &cleanupPolicy, crt)
		if len(cleanup) > 0 {
			log.Info("proxy cleanup（已禁用）", "cmds", len(cleanup))
		}
		for _, c := range cleanup {
			if err := runOp(dry, c.argv); err != nil && !c.optional {
				fmt.Fprintf(os.Stderr, "proxy cleanup %v: %v\n", c.argv, err)
				fail = 1
			}
		}
		if !dry && !isPCProxyForm(snap) {
			if err := removeGatewayProxyArtifacts(snap); err != nil {
				fmt.Fprintf(os.Stderr, "proxy artifact cleanup: %v\n", err)
				fail = 1
			}
		}

		// PC hook 读到禁用策略后自动回收；不与会话并发修改路由。
	}
	for _, e := range plan.ExtraExec {
		if err := runOp(dry, e.Argv); err != nil {
			fmt.Fprintf(os.Stderr, "exec %v: %v\n", e.Argv, err)
			log.Error("附加命令失败", "argv", strings.Join(e.Argv, " "), "err", err)
			fail = 1
		}
	}

	// 路由/client 应用成功后再提交出口专表；此前失败时保留上一代出口规则。
	exitDev := plan.ProxyExitDevice
	var exitPolicy *domain.ProxyPolicy
	if plan.Proxy != nil {
		exitPolicy = plan.Proxy.Policy
		if exitDev == "" {
			exitDev = plan.Proxy.Runtime.TunDevice
		}
	}
	if fail == 0 && exitDev != "" {
		exitDev = resolveDevice(exitDev, plan.LocalAddresses)
		if err := syncProxyExitFirewall(snap, exitPolicy, exitDev, plan.LegacyProxyExit,
			func(argv []string, input string) (string, error) { return runProxyFirewall(dry, argv, input) }); err != nil {
			log.Error("出口 NAT/ACL 应用或清理失败", "err", err)
			fmt.Fprintf(os.Stderr, "proxy exit firewall: %v\n", err)
			fail = 1
		}
	}

	if fail == 0 && !dry && exitDev != "" && snap.OS == "linux" && snap.Capabilities["nft"] {
		explicitOff := proxyExitExplicitOff(exitPolicy, plan.LegacyProxyExit)
		var scope proxyExitScope
		if (exitPolicy != nil && exitPolicy.Enabled && exitPolicy.IsServerLike()) || explicitOff {
			var scopeErr error
			scope, scopeErr = proxyExitScopeFromSnapshot(snap, exitDev)
			if scopeErr != nil {
				return 1
			}
		}
		if err := writeProxyExitReplayArtifactWithDeny(utils.GetMyNetHome(), exitDev, scope, exitPolicy, explicitOff); err != nil {
			fmt.Fprintf(os.Stderr, "proxy exit replay artifact: %v\n", err)
			fail = 1
		}
	}

	// 失败回滚（§6「新配置应用失败不得清除旧配置」）：撤掉**本轮刚装上的**
	// 路由/防火墙/接口，让 FIB 回到上一代。三处不在此列，各有理由：
	//   - pinDefaultGateway 不回滚：它把被隧道盖住的默认网关钉回物理口，
	//     回滚 = 重新劫持网关，直接断网
	//   - Proxy client 段不回滚；出口 NAT/ACL 在成功收尾时单独原子提交/局部回退
	//   - ExtraExec 不回滚：逃生舱 argv 不可逆，硬猜逆命令比不回滚更危险
	if fail != 0 && !dry && !applied.empty() {
		cmds := rollbackCmds(snap, &applied)
		log.Warn("apply 失败，回滚本轮已应用的操作（保留上一代配置）",
			"routes", len(applied.routes), "firewall", len(applied.firewall),
			"ifaces", len(applied.ifaces), "rollback_cmds", len(cmds))
		rbFail := 0
		for _, c := range cmds {
			if err := runOp(false, c.argv); err != nil {
				fmt.Fprintf(os.Stderr, "rollback（%s）%v: %v\n", c.note, c.argv, err)
				rbFail = 1
			}
		}
		if rbFail == 0 {
			log.Info("回滚完成，已恢复上一代配置")
		} else {
			log.Error("回滚部分失败，需人工核对 FIB/防火墙")
		}
	}

	if fail == 0 && !dry {
		if err := recordFriendRoutes(plan.friendEnvelope, applied.routes); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	if fail == 0 {
		log.Info("apply 完成", "dry", dry)
	} else {
		log.Error("apply 部分失败", "fail", fail, "dry", dry)
	}
	return fail
}

// preferBSDNetTools 当前环境是否该用 route/ifconfig 而不是 ip。
//
// Linux 使用 iproute2，macOS/BSD 使用 route/ifconfig；不能因为 PC/GW 形态
// 或偶然安装了同名 ip 工具而混用 OS 方言。无 OS 信息的旧快照才按工具能力选择。
func preferBSDNetTools(snap *shared.SystemSnapshot) bool {
	if snap == nil {
		// 测试与未知快照：保持既有 `ip route` 形状，避免静默换方言
		return false
	}
	switch snap.OS {
	case "darwin", "freebsd", "openbsd", "netbsd":
		return true
	case "linux":
		return false
	}
	return !snap.Capabilities["ip"]
}

// resolveDevice 把 bundle 里的**逻辑设备名**解析成此刻真实存在的接口。
//
// 情况一（darwin/gnb）：配置写 ifname gnb_tun，但 gnb_drv_darwin.c:249-252
// 在 tun_alloc 之后用 UTUN_OPT_IFNAME 把 ifname 覆盖成 utunN。
// 情况二（windows/gnb + wintun）：适配器名是 **P2PNet**，不是 gnb_tun；
// netsh 的 interface= 吃**名称或 ifIndex**（MicrosoftDocs netsh-interface.md）。
// 情况三：接口还在、名字也对，直接用。
// 解析不出来时**原样返回**，让后面的命令去失败 —— 静默换成别的接口
// 会把路由装到错误的网卡上，比失败更糟。
func resolveDevice(name string, localAddrs []string) string {
	if name == "" {
		return name
	}
	if _, err := net.InterfaceByName(name); err == nil {
		return platformIfaceToken(name)
	}
	// 0) macOS 原生系统调用：直接从当前 gnb.pid 持有的 PF_SYSTEM 控制套接字拿到真实 utunN，
	// 避免同机残留旧 utun 同 IP 时被按序号误选（零子进程）。
	if owned := activeGnbUtunIface(utils.GetMyNetHome()); owned != "" {
		if len(localAddrs) == 0 || ifaceHasAnyIP(owned, localAddrs) {
			return platformIfaceToken(owned)
		}
	}
	// 1) 用本机 overlay IP 反查（darwin utunN / windows P2PNet）
	for _, cidr := range localAddrs {
		ip := parseAddr(cidr)
		if ip == nil {
			continue
		}
		if iface := ifaceWithIP(ip); iface != "" {
			return platformIfaceToken(iface)
		}
	}
	// 2) 平台隧道口兜底（windows wintun P2PNet / ifIndex）
	return platformTunnelIface(name)
}

func parseAddr(s string) net.IP {
	if ip, _, err := net.ParseCIDR(s); err == nil {
		return ip
	}
	return net.ParseIP(s)
}

func ifaceHasAnyIP(ifaceName string, localAddrs []string) bool {
	ifc, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return false
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return false
	}
	for _, cidr := range localAddrs {
		want := parseAddr(cidr)
		if want == nil {
			continue
		}
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.Equal(want) {
				return true
			}
		}
	}
	return false
}

func ifaceWithIP(ip net.IP) string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if ipnet.IP.Equal(ip) {
				return iface.Name
			}
		}
	}
	return ""
}

// isHostDest 目的地是主机路由（/32、/128 或裸 IP）还是网段。
func isHostDest(dest string) bool {
	if _, ipnet, err := net.ParseCIDR(dest); err == nil {
		ones, bits := ipnet.Mask.Size()
		return ones == bits
	}
	return net.ParseIP(dest) != nil
}

// hostDestIP 主机路由在 BSD `route` 下要传裸 IP，不带 /32。
func hostDestIP(dest string) string {
	if ip, _, err := net.ParseCIDR(dest); err == nil {
		return ip.String()
	}
	return dest
}

func routeCmds(snap *shared.SystemSnapshot, r RouteOp) []routeCmd {
	// Windows 优先：它既无 `ip` 也无 `route(8)`，preferBSDNetTools 会误判。
	if snap != nil && snap.OS == "windows" {
		return netshRouteCmds(r)
	}
	if preferBSDNetTools(snap) {
		return bsdRouteCmds(r)
	}
	verb := map[string]string{"add": "add", "replace": "replace", "del": "del"}[r.Action]
	if verb == "" {
		verb = "replace"
	}
	argv := []string{"ip", "route", verb, r.Destination}
	if r.Gateway != "" {
		argv = append(argv, "via", r.Gateway)
	}
	if r.Device != "" {
		argv = append(argv, "dev", r.Device)
	}
	if r.Metric > 0 {
		argv = append(argv, "metric", fmt.Sprintf("%d", r.Metric))
	}
	return []routeCmd{{argv: argv}}
}

// netshRouteCmds Windows 的 netsh 方言。
//
// 语法取自 MicrosoftDocs windowsserverdocs netsh-interface.md（2025-10）：
//
//	netsh interface ipv4 add route    [prefix=]<IPv4>/<len> [interface=]<string> [nexthop=]<IPv4> …
//	netsh interface ipv4 delete route [prefix=]<IPv4>/<len> [interface=]<string> [nexthop=]<IPv4> [store=]…
//
// 说明：
//   - `interface` 是**名称或索引**（resolveDevice 给出的名称）
//   - `nexthop` 仅在前缀非 on-link 时需要（我们经隧道口的对端 /32 与 LAN 都是 on-link）
//   - 用 **具名参数**（prefix= interface=）：位置参数在接口名异常时会报
//     「文件名、目录名或卷标语法不正确」/「找不到元素」（183 实测）
//   - store=active：随重启消失，与 apply --clear 对称，不污染 persistent 存储
func netshRouteCmds(r RouteOp) []routeCmd {
	prefix := r.Destination
	if isHostDest(prefix) {
		if ip := net.ParseIP(hostDestIP(prefix)); ip != nil {
			prefix = ip.String() + "/32"
		}
	}
	verb := map[string]string{"add": "add", "replace": "add", "del": "delete"}[r.Action]
	if verb == "" {
		verb = "add"
	}
	build := func(v string) []string {
		argv := []string{"netsh", "interface", "ipv4", v, "route", "prefix=" + prefix}
		if r.Device != "" {
			// 文档：interface=<名称或索引>
			argv = append(argv, "interface="+r.Device)
		}
		// nexthop 仅非 on-link；我们只走隧道口 on-link，除非显式给了 Gateway
		if r.Gateway != "" {
			argv = append(argv, "nexthop="+r.Gateway)
		}
		if v == "add" && r.Metric > 0 {
			argv = append(argv, fmt.Sprintf("metric=%d", r.Metric))
		}
		argv = append(argv, "store=active")
		return argv
	}
	if r.Action == "del" {
		return []routeCmd{{argv: build("delete")}}
	}
	if r.Action == "add" {
		return []routeCmd{{argv: build("add")}}
	}
	// replace：netsh 无 replace，先 delete（忽略不存在）再 add —— 但只在
	// 所有权闸放行后才会走到这里（见 executeApply）。
	return []routeCmd{
		{argv: build("delete"), optional: true},
		{argv: build("add")},
	}
}

// bsdRouteCmds darwin/net-tools 的 route 方言。
//
// macOS 的 route 没有 replace，只能 delete（忽略「不存在」）+ add。
// metric 在这条方言下没有对应物，直接丢掉而不是拼一个无效参数。
func bsdRouteCmds(r RouteOp) []routeCmd {
	kind := "-net"
	dest := r.Destination
	if isHostDest(dest) {
		kind = "-host"
		dest = hostDestIP(dest)
	}
	build := func(verb string) []string {
		argv := []string{"route", "-n", verb, kind, dest}
		// delete 只要目的地；带上 -interface 在接口已换名（utun 重分配）时
		// 反而删不掉旧路由。
		if verb == "delete" {
			return argv
		}
		if r.Gateway != "" {
			argv = append(argv, r.Gateway)
		} else if r.Device != "" {
			argv = append(argv, "-interface", r.Device)
		}
		return argv
	}
	switch r.Action {
	case "del":
		return []routeCmd{{argv: build("delete")}}
	case "add":
		return []routeCmd{{argv: build("add")}}
	default: // replace
		return []routeCmd{
			{argv: build("delete"), optional: true},
			{argv: build("add")},
		}
	}
}

// firewallArgv 只翻译**系统里已有管理面的**那类意图（open-port）。
//
// NAT / 转发这类**规则本体不进 Go**（2026-10-16 裁定「firewall 是 L6 的事情，
// 交给系统，不在 go 中实现」）：规则活在**产物文件**里（firewall_persist_common.go
// 渲染），由 Go 写文件 + **委托系统自己的加载器**装（fw4 include / nft -f），
// 见 LoadFirewallRules。Go 不拼 `nft add rule`，也就不存在「Go 拼的规则与
// 重放产物不一致」「flush 后 add 失败导致丢规则」这类问题。
func firewallArgv(snap *shared.SystemSnapshot, f FirewallOp) []string {
	// 规则本体**一律不在此翻译**：NAT（ensure-masq）与放行（open-port）都进产物
	// （FirewallNftRules 的 postrouting / input 链），由 LoadFirewallRules 委托
	// 系统加载器装。这里恒返回 nil —— 谁把规则加回来，谁就破坏了单一来源。
	_ = snap
	_ = f
	return nil
}

// defaultIfaceFromSnapshot 从 detector 产出的 detail.routing 取默认出口网卡（oif）。
//
// 这是**节点侧事实**，所以由 apply 期解析，云端不下发 —— 网关意图只说「要对转发
// 做 NAT」，出接口填哪张是这台机器自己的事（spec/route-firewall-split.md §1）。
// 解析不出返回空串，调用方**跳过并报错**：猜一个网卡比不装更危险。
func defaultIfaceFromSnapshot(snap *shared.SystemSnapshot) string {
	if snap == nil || snap.Detail == nil {
		return ""
	}
	raw, ok := snap.Detail["routing"]
	if !ok {
		return ""
	}
	var r struct {
		DefaultIface string `json:"default_iface"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return ""
	}
	return strings.TrimSpace(r.DefaultIface)
}

func ifaceArgv(snap *shared.SystemSnapshot, i IfaceOp) []string {
	verb := map[string]string{"up": "up", "down": "down"}[i.Action]
	if preferBSDNetTools(snap) {
		return []string{"ifconfig", i.Name, verb}
	}
	return []string{"ip", "link", "set", "dev", i.Name, verb}
}

// ifaceInverseAction 只反转我们做过的那一半：up→down、down→up。
func ifaceInverseAction(action string) string {
	switch action {
	case "up":
		return "down"
	case "down":
		return "up"
	default:
		return action
	}
}

// firewallRollbackArgv 按**同一 rule spec** 反删防火墙规则（iptables -D / nft delete rule）。
//
// 与 firewallArgv 严格对称：同一 table/chain/匹配式/动作，只把安装动词换成删除。
// 不是「按注释扫一遍删」——那会误删管理员自己写的同规则；这里删的正是本轮刚追加的那条。
// 只在 rollback（原始 apply 已失败）里调用，因此命令一律 optional：回滚失败要如实报告，
// 但不能盖掉真正的失败原因。
func firewallRollbackArgv(snap *shared.SystemSnapshot, f FirewallOp) []string {
	switch f.Action {
	case "ensure-masq":
		// 规则本体不再由 Go 装（见 firewallArgv 顶部注释），因此没有「本轮刚追加的
		// 那条」需要按同一 spec 反删 —— 撤销归产物与系统加载面，这里返回 nil。
		return nil
	case "open-port":
		// 同 ensure-masq：放行规则也不由 Go 装，撤销归产物/系统面。
		return nil
	default:
		return nil
	}
}

// rollbackCmds 由已应用的操作推出逆操作命令（后装的先撤）。
//
// 路由只反转 add/replace → del：del 是「按所有权闸删掉的自己的路由」，
// 其逆（重装）不在计划里也不该猜 —— 旧一代若要恢复，由「保留上一代配置」
// 那条路径负责，不由本函数负责重建。
func rollbackCmds(snap *shared.SystemSnapshot, j *applyJournal) []routeCmd {
	out := make([]routeCmd, 0, len(j.routes)+len(j.firewall)+len(j.ifaces))
	for i := len(j.routes) - 1; i >= 0; i-- {
		r := j.routes[i]
		if r.Action == "del" {
			continue
		}
		inv := RouteOp{Destination: r.Destination, Gateway: r.Gateway, Device: r.Device, Action: "del"}
		for _, c := range routeCmds(snap, inv) {
			c.optional = true
			c.note = "rollback route"
			out = append(out, c)
		}
	}
	for i := len(j.firewall) - 1; i >= 0; i-- {
		if argv := firewallRollbackArgv(snap, j.firewall[i]); len(argv) != 0 {
			out = append(out, routeCmd{argv: argv, optional: true, note: "rollback firewall"})
		}
	}
	for i := len(j.ifaces) - 1; i >= 0; i-- {
		op := j.ifaces[i]
		inv := IfaceOp{Name: op.Name, Action: ifaceInverseAction(op.Action), MTU: op.MTU}
		out = append(out, routeCmd{argv: ifaceArgv(snap, inv), optional: true, note: "rollback iface"})
	}
	return out
}

// resolveBin 把命令名解析成可执行路径。
//
// ⚠️ daemon 环境的 PATH 往往是残的：systemd 的默认 PATH 不含 /sbin，
// 我们手工起 mynetd 时也容易漏掉 /sbin —— 而 `route`/`ifconfig` 就在
// /sbin 里。症状是 apply 在终端能跑、在向导里报
// `exec: "route": executable file not found in $PATH`。
// 所以 LookPath 失败后再扫几个系统目录，而不是直接丢给 exec。
func resolveBin(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, dir := range []string{"/sbin", "/usr/sbin", "/usr/bin", "/bin"} {
		p := filepath.Join(dir, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return name
}

func runOp(dry bool, argv []string) error {
	if len(argv) == 0 {
		return fmt.Errorf("empty argv")
	}
	if dry {
		fmt.Printf("DRY-RUN: %v\n", argv)
		return nil
	}
	argv = append([]string{resolveBin(argv[0])}, argv[1:]...)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// localConnectedNets 本机物理口的直连 IPv4 网段（跳过 lo / 隧道口）。
//
// 隧道口（utun/tun/gnb/wg）不算：它们是我们自己装路由的目标，
// 用它们的网段去过滤会把自己的 overlay 路由也滤掉。
func localConnectedNets() []*net.IPNet {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var nets []*net.IPNet
	for _, iface := range ifaces {
		name := iface.Name
		if strings.HasPrefix(name, "lo") ||
			strings.HasPrefix(name, "utun") ||
			strings.HasPrefix(name, "tun") ||
			strings.HasPrefix(name, "gnb") ||
			strings.HasPrefix(name, "wg") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || ipnet.IP.To4() == nil {
				continue
			}
			nets = append(nets, ipnet)
		}
	}
	return nets
}

// parseDestNet 目的地解析成 IPv4 网段；裸 IP 当 /32。
func parseDestNet(dest string) *net.IPNet {
	if dest == "" {
		return nil
	}
	if _, ipnet, err := net.ParseCIDR(dest); err == nil {
		if ipnet.IP.To4() == nil {
			return nil
		}
		return ipnet
	}
	ip := net.ParseIP(dest)
	if ip == nil || ip.To4() == nil {
		return nil
	}
	return &net.IPNet{IP: ip.To4(), Mask: net.CIDRMask(32, 32)}
}

// overlapsAny dest 与任一网段互相包含即冲突。
// 同网段（192.168.0.0/24 vs 本机 192.168.0.0/24）是最常见形态；
// 更宽的 /16 盖住本机 /24 同样劫持。
func overlapsAny(dest *net.IPNet, nets []*net.IPNet) bool {
	if dest == nil {
		return false
	}
	for _, n := range nets {
		if n == nil {
			continue
		}
		if n.Contains(dest.IP) || dest.Contains(n.IP) {
			return true
		}
	}
	return false
}

// pinDefaultGateway 网关被隧道 /24 盖住时，把它钉回物理口 /32。
//
// 对齐 openwrt route_policy.sh:146 的 fix_wan_gateway_route：
// **先查再钉** —— 网关本来就在直连口上时动它，反而会写出错误的
// 邻接项（实测 `add -host gw -interface en0` 把 MAC 写成本机网卡，
// ping 网关 100% 丢包、整机断外网）。已与本机直连网段冲突的路由
// 在装之前就被 filter 跳过了，这里只是残留覆盖的兜底。
func pinDefaultGateway(snap *shared.SystemSnapshot, dry bool) error {
	gw, dev := defaultGateway()
	if gw == "" || dev == "" {
		return nil
	}
	if !gatewayHijacked(gw) {
		return nil
	}
	// BSD：via <gw> 而不是 -interface —— 前者走正常 ARP，后者会钉错 MAC。
	r := RouteOp{Destination: gw + "/32", Gateway: gw, Device: dev, Action: "replace"}
	if preferBSDNetTools(snap) {
		// host 路由去掉 /32 后缀；gateway 保留（见上）
		r.Destination = gw
	}
	for _, c := range routeCmds(snap, r) {
		if err := runOp(dry, c.argv); err != nil {
			if c.optional {
				continue
			}
			return err
		}
	}
	return nil
}

// gatewayHijacked 默认网关当前是否被路由进隧道口。
//
// 这里要的是**转发路径**（最长前缀 + 默认路由兜底），不是所有权：网关一般
// 没有自己的 /32，只有覆盖路由能暴露它被隧道盖住了。
func gatewayHijacked(gw string) bool {
	dev := routeLookupDev(gw)
	if dev == "" {
		return false
	}
	return strings.HasPrefix(dev, "utun") || strings.HasPrefix(dev, "tun") ||
		strings.HasPrefix(dev, "gnb") || strings.HasPrefix(dev, "wg")
}

// 判断和日志共用同一次查询，避免重载期间多次查询得到不同接口。
type routeOwner struct{ dev, gateway, flags string }
type routeStats struct{ installed, deleted, skipped, failed, previewed int }

// 按计划项计数，replace 的可选删除和添加合计一次。统计发生在后续回滚之前。
func applyRoutes(snap *shared.SystemSnapshot, plan *ApplyPlan, dry bool, applied *applyJournal, localNets []*net.IPNet, lookup func(string) routeOwner, run func(bool, []string) error) routeStats {
	log := logger.Comp("apply")
	var stats routeStats
	var routes []RouteOp
	for _, r := range plan.Routes {
		if n := parseDestNet(r.Destination); n != nil && overlapsAny(n, localNets) {
			fmt.Fprintf(os.Stderr, "skip route %s: 与本机直连网段冲突（防路由劫持）\n", r.Destination)
			stats.skipped++
			log.Warn("跳过路由（与直连网段冲突）", "dest", r.Destination, "reason", "connected_overlap", "expected_dev", r.Device)
			continue
		}
		routes = append(routes, r)
	}
	for _, r := range routes {
		r.Device = resolveDevice(r.Device, plan.LocalAddresses)
		owner := lookup(r.Destination)
		// Darwin may cache a scoped host lookup through the default gateway
		// while utun restarts. Add an unscoped host route without deleting
		// the cache entry or any competing route created after the lookup.
		if snap != nil && snap.OS == "darwin" && darwinGatewayClone(owner, r) {
			r.Action = "add"
		} else if !routeTouchedWithExists(owner.dev, r.Device, ifaceExistsByName) {
			stats.skipped++
			fmt.Fprintf(os.Stderr, "skip route %s: 现挂在 %s，保留已有路由 expected_dev=%s gateway=%s flags=%s reason=foreign_route\n", r.Destination, owner.dev, r.Device, owner.gateway, owner.flags)
			log.Warn("跳过路由（其他接口占用）", "dest", r.Destination, "owner", owner.dev, "expected_dev", r.Device, "gateway", owner.gateway, "flags", owner.flags, "reason", "foreign_route")
			continue
		}
		ok := true
		for _, c := range routeCmds(snap, r) {
			if err := run(dry, c.argv); err != nil {
				if c.optional {
					continue
				}
				fmt.Fprintf(os.Stderr, "route %s %s: %v\n", r.Action, r.Destination, err)
				log.Error("路由失败", "action", r.Action, "dest", r.Destination, "err", err)
				ok = false
			}
		}
		if !ok {
			stats.failed++
		} else if dry {
			stats.previewed++
		} else {
			if r.Action == "del" {
				stats.deleted++
			} else {
				stats.installed++
			}
			applied.recordRoute(r)
		}
	}

	report := log.Info
	if stats.failed > 0 {
		report = log.Error
	} else if stats.skipped > 0 {
		report = log.Warn
	}
	report("apply 路由执行统计", "routes", len(plan.Routes), "installed", stats.installed, "deleted", stats.deleted, "skipped", stats.skipped, "failed", stats.failed, "previewed", stats.previewed, "dry", dry)
	return stats
}

// routeTouched 纯策略：owner 是目的地现挂设备（"" = 空闲），
// ourDev 是本次操作的目标隧道口。只有空闲或自己装的才准动。
func routeTouched(owner, ourDev string) bool {
	return routeTouchedWithExists(owner, ourDev, nil)
}

// routeTouchedWithExists 在 routeTouched 基础上，允许接管 macOS 已销毁的旧 utunN
// 残留路由（gnb 重启换号 utun7→utun9 时，已不存在的 utun7 不算“别人的活隧道”）。
func routeTouchedWithExists(owner, ourDev string, ifaceExists func(string) bool) bool {
	if owner == "" {
		return true
	}
	if ourDev != "" && owner == ourDev {
		return true
	}
	if ifaceExists != nil && strings.HasPrefix(owner, "utun") && strings.HasPrefix(ourDev, "utun") && !ifaceExists(owner) {
		return true
	}
	return false
}

// clearTunnelRoutes 清掉**本节点受管隧道口**上的路由（`mynet apply --clear`）。
//
// 口径见 spec/route-apply-unification.md §2：只清 `dev <tun>`，绝不按目的地盲删；
// `<tun>` 的唯一来源是 bundle 的 node.interface（TunDevice），执行期再解析成
// 真实设备（darwin 的 gnb 实际落在 utunN）。
//
// ⚠️ 不能按 utun/tun/gnb/wg 名字前缀枚举：同机并存的手工隧道不是我们的。
// 实测 .178：mynet 的 gnb_tun 与手工 wg_arthur（10.66.66.12）并存，前缀枚举
// 会在 stop 时删掉 wg_arthur 上的 `10.66.66.0/24` 回程路由，该隧道随即单向断。
// 解析不出受管口时跳过并报错，不猜设备。
func clearTunnelRoutes(snap *shared.SystemSnapshot, dry bool) int {
	env, err := loadBundleEnvelope()
	if err != nil {
		fmt.Fprintf(os.Stderr, "apply --clear: 读 bundle 失败，无法确定受管隧道口，跳过清理（不猜设备）: %v\n", err)
		return 1
	}
	dev, err := managedTunnelDevice(env)
	if err != nil {
		fmt.Fprintf(os.Stderr, "apply --clear: 无法确定受管隧道口，跳过清理（不猜设备）: %v\n", err)
		return 1
	}
	dests := routesOnDevice(dev)
	if len(dests) == 0 {
		fmt.Printf("clear %s: 无路由可清（设备不在或表为空）\n", dev)
		return 0
	}
	fmt.Printf("clear %s: %d 条\n", dev, len(dests))
	fail := 0
	for _, dest := range dests {
		r := RouteOp{Destination: dest, Device: dev, Action: "del"}
		for _, c := range routeCmds(snap, r) {
			if err := runOp(dry, c.argv); err != nil {
				if c.optional {
					continue
				}
				fmt.Fprintf(os.Stderr, "clear %s %s: %v\n", dev, dest, err)
				fail = 1
			}
		}
	}
	return fail
}

// managedTunnelDevice 受管隧道口的**真实**接口名。
// 权威名来自 bundle（node.interface）；resolveDevice 负责 darwin 的 utunN 反查
// （用 bundle 的本机 overlay 地址，与 apply 装路由同一套解析）。
func managedTunnelDevice(env *domain.BundleEnvelope) (string, error) {
	logical, err := env.TunDevice()
	if err != nil {
		return "", err
	}
	dev := resolveDevice(logical, env.Network.Addresses)
	if dev == "" {
		return "", fmt.Errorf("bundle 接口名 %q 解析不到真实设备", logical)
	}
	return dev, nil
}

// normalizeBSDDest netstat 的 192.168.8 这种缩写 → 192.168.8.0/24。
func normalizeBSDDest(d string) string {
	if strings.Contains(d, "/") {
		return d
	}
	parts := strings.Split(d, ".")
	switch len(parts) {
	case 1:
		return d + ".0.0.0/8"
	case 2:
		return d + ".0.0/16"
	case 3:
		return d + ".0/24"
	default:
		if net.ParseIP(d) != nil {
			return d + "/32"
		}
		return d
	}
}

// firewall 批量写入仍由 L6 的唯一执行入口持有，stdin 不经 shell 插值。
// loadProxyNFT is the L6 commit point for validated gateway classifiers
// and the PC session's temporary IPv6 filter. "-" consumes one atomic batch.
func loadProxyNFT(run proxyFirewallRun, path, batch string) (string, error) {
	return run([]string{"nft", "-f", path}, batch)
}

func runProxyFirewall(dry bool, argv []string, input string) (string, error) {
	if len(argv) == 0 {
		return "", fmt.Errorf("empty firewall argv")
	}
	if dry {
		fmt.Printf("DRY-RUN firewall: %v\n%s", argv, input)
		return "", nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, resolveBin(argv[0]), argv[1:]...)
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s: %w: %s", argv[0], err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func darwinGatewayClone(o routeOwner, r RouteOp) bool {
	if (r.Action != "add" && r.Action != "replace") || !isHostDest(r.Destination) ||
		!strings.HasPrefix(r.Device, "utun") || r.Gateway != "" || net.ParseIP(o.gateway).To4() == nil ||
		net.ParseIP(hostDestIP(r.Destination)).To4() == nil {
		return false
	}
	flags := "," + o.flags + ","
	for _, f := range []string{"UP", "HOST", "GATEWAY", "WASCLONED", "IFSCOPE"} {
		if !strings.Contains(flags, ","+f+",") {
			return false
		}
	}
	for _, f := range []string{"STATIC", "REJECT", "BLACKHOLE", "LLINFO"} {
		if strings.Contains(flags, ","+f+",") {
			return false
		}
	}
	return true
}
