package mynet

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/mynet-club/mynet_agent/shared"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// Only host addresses on the current tunnel can identify a peer. Never expand
// a peer's routed subnets (or WireGuard default route) into that identity.
func sourceNodeIPs(env *domain.BundleEnvelope) map[string]string {
	result := map[string]string{}
	owners := map[string]string{}
	add := func(id, raw string) {
		ip, err := netip.ParseAddr(strings.SplitN(raw, "/", 2)[0])
		if err != nil || !ip.Is4() || id == "" || id == env.Node.ID {
			return
		}
		addr := ip.String()
		if old, ok := owners[addr]; ok && old != id {
			result[old] = ""
			result[id] = ""
			return
		}
		owners[addr] = id
		if old, ok := result[id]; ok && old != addr {
			result[id] = ""
			return
		}
		result[id] = addr
	}
	if env.Gnb != nil {
		for _, n := range env.Gnb.Nodes {
			add(n.NodeID, n.TunAddress)
		}
	}
	if env.WireGuard != nil {
		for _, p := range env.WireGuard.Peers {
			id := p.BusinessNodeID
			if id == "" {
				id = p.ID
			}
			for _, s := range p.AllowedIPs {
				if strings.HasSuffix(s, "/32") {
					add(id, s)
				}
			}
		}
	}
	return result
}

func sourceActive(snap *shared.SystemSnapshot, p *domain.ProxyPolicy, rt ProxyRuntime) bool {
	return snap != nil && !isPCProxyForm(snap) && p.IsClientLike() && rt.SourceACL != nil && rt.SourceACL.Enabled
}

func validateSourceRuntime(snap *shared.SystemSnapshot, p *domain.ProxyPolicy, rt ProxyRuntime) error {
	if !sourceActive(snap, p, rt) {
		return nil
	}
	if (snap.OS != "linux" && snap.OS != "openwrt") || !snap.Capabilities["nft"] {
		return fmt.Errorf("来源 ACL 需要 Linux/OpenWrt 网关及 nftables")
	}
	if err := rt.SourceACL.Validate(); err != nil {
		return err
	}
	if err := domain.ValidateTunDevice(rt.TunDevice); err != nil {
		return err
	}
	if p.FullTunnel || p.DoHMode == "tunnel" {
		return fmt.Errorf("启用来源 ACL 前请关闭全隧道和 DoH 强制隧道")
	}
	if p.Split == nil {
		return fmt.Errorf("缺少全局目标分流策略")
	}
	if p.EffectiveTable() <= 0 || p.EffectiveTable() >= 253 && p.EffectiveTable() <= 255 || p.EffectiveFwmark() <= 0 {
		return fmt.Errorf("来源 ACL 的策略路由表或标记无效")
	}
	for _, dev := range rt.SourceACL.LAN {
		if dev == rt.TunDevice || dev == rt.WANDevice {
			return fmt.Errorf("LAN 入口不能是隧道或 WAN")
		}
	}
	for _, r := range rt.SourceACL.Rules {
		for _, g := range r.Groups {
			for _, id := range g.Nodes {
				addr, err := netip.ParseAddr(rt.SourceNodes[id])
				if err != nil || !addr.Is4() {
					return fmt.Errorf("节点 %s 没有唯一的隧道 IPv4 地址", id)
				}
			}
		}
	}
	return nil
}

// Check live interfaces at installation, after the host has prepared links.
// A misspelled ingress would silently turn a deny rule into a no-op.
func checkSourceIngress(a *domain.SourceACL) error {
	if a == nil || !a.Enabled || len(a.LAN) == 0 {
		return nil
	}
	routes, err := runProxyFirewall(false, []string{"ip", "-4", "route", "show", "default"}, "")
	if err != nil {
		return err
	}
	fields := strings.Fields(routes)
	for _, dev := range a.LAN {
		if _, err := net.InterfaceByName(dev); err != nil {
			return fmt.Errorf("找不到 LAN 入口 %s", dev)
		}
		for i, f := range fields {
			if f == "dev" && i+1 < len(fields) && fields[i+1] == dev {
				return fmt.Errorf("LAN 入口 %s 是默认出口", dev)
			}
		}
	}
	return nil
}

const sourceMarker = "# mynet-source-acl-v1"

// Reserve two whole connmark values only for previously unmarked flows.
// Never overwrite connmarks owned by other routing software.
const sourceDirectCT = "0x4d590001"
const sourceProxyCT = "0x4d590002"

func sourceInstalled(home string) bool {
	data, _ := os.ReadFile(FirewallProxyNftPath(home))
	return strings.Contains(string(data), sourceMarker)
}

// The parent batch already flushed PREROUTING, so no rule can reference an old
// action chain. Rebuild in the same nft transaction, including the egress guard.
func sourceNftRules(p *domain.ProxyPolicy, rt ProxyRuntime, enabled bool) []routeCmd {
	var cmds []routeCmd
	emit := func(line string) { cmds = append(cmds, routeCmd{argv: []string{"nft", line}}) }
	rule := func(chain, expr string) { emit("add rule ip mynet_proxy " + chain + " " + expr) }
	for _, chain := range []string{"src_white", "src_black", "src_direct", "src_proxy", "src_guard"} {
		suffix := ""
		if chain == "src_guard" {
			suffix = " { type filter hook forward priority -151; policy accept; }"
		}
		emit("add chain ip mynet_proxy " + chain + suffix)
		emit("flush chain ip mynet_proxy " + chain)
	}
	if !enabled {
		for _, chain := range []string{"src_white", "src_black", "src_direct", "src_proxy", "src_guard"} {
			emit("delete chain ip mynet_proxy " + chain)
		}
		return cmds
	}
	emit(fmt.Sprintf("%s %d %d %s", sourceMarker, p.EffectiveFwmark(), p.EffectiveTable(), rt.TunDevice))
	mark := fmt.Sprintf("%#x", p.EffectiveFwmark())
	// Do not let a missing tunnel default fall through to the ordinary WAN.
	rule("src_guard", fmt.Sprintf("meta mark %s oifname != %q counter drop", mark, rt.TunDevice))
	for _, chain := range []string{"src_direct", "src_proxy", "src_white", "src_black"} {
		rule(chain, "ct state established ct mark "+sourceDirectCT+" return")
		rule(chain, "ct state established ct mark "+sourceProxyCT+" meta mark set "+mark+" return")
	}
	rule("src_proxy", "ct mark 0 ct mark set "+sourceProxyCT)
	rule("src_proxy", "meta mark set "+mark+" counter return")
	rule("src_direct", "ct mark 0 ct mark set "+sourceDirectCT)
	rule("src_direct", "counter return")
	rule("src_white", "ip daddr @mynet_proxy goto src_proxy")
	rule("src_white", "goto src_direct")
	rule("src_black", "ip daddr @mynet_proxy goto src_direct")
	rule("src_black", "goto src_proxy")
	rule(ProxyChainMark, "ct direction reply return")
	rule(ProxyChainMark, "fib daddr type { local, broadcast, multicast } return")
	rule(ProxyChainMark, "ip daddr { 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4 } return")
	a := rt.SourceACL
	actions := map[string]string{"direct": "goto src_direct", "proxy": "goto src_proxy", "whitelist": "goto src_white", "blacklist": "goto src_black", "deny": "drop"}
	for _, r := range a.Rules {
		groups := r.Groups
		if r.All {
			groups = []domain.SourceGroup{{}}
		}
		for _, g := range groups {
			devs := a.LAN
			expr := ""
			if len(g.Nodes) > 0 {
				devs = []string{rt.TunDevice}
				ips := []string{}
				for _, id := range g.Nodes {
					ips = append(ips, rt.SourceNodes[id])
				}
				expr += " ip saddr { " + strings.Join(ips, ", ") + " }"
			}
			if len(g.Addresses) > 0 {
				expr += " ip saddr { " + strings.Join(g.Addresses, ", ") + " }"
			}
			if len(g.MACs) > 0 {
				expr += " ether saddr { " + strings.Join(g.MACs, ", ") + " }"
			}
			for _, dev := range devs {
				rule(ProxyChainMark, fmt.Sprintf("iifname %q%s counter %s", dev, expr, actions[r.Action]))
			}
		}
	}
	fallback := "src_white"
	if p.Split.MatchMode == domain.ProxyMatchInverted {
		fallback = "src_black"
	}
	// Only explicit source overrides are ingress-scoped. Other ingress
	// interfaces keep the original global PREROUTING split.
	rule(ProxyChainMark, "goto "+fallback)
	return cmds
}

// Never publish a replay file that the kernel rejected. The staged file has
// no .nft suffix so fw4 and nftables include globs cannot load it.
func installSourceBatch(home, batch string, run proxyFirewallRun) error {
	path := FirewallProxyNftPath(home)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".source-acl-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.WriteString(batch); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if _, err = run([]string{"nft", "-f", f.Name()}, ""); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// Stop, role changes and gateway -> PC transitions retire the replay file too.
func retireSourceACL(snap *shared.SystemSnapshot, dry bool) error {
	if dry || snap == nil || isPCProxyForm(snap) || !sourceInstalled(utils.GetMyNetHome()) {
		return nil
	}
	data, err := os.ReadFile(FirewallProxyNftPath(utils.GetMyNetHome()))
	if err != nil {
		return err
	}
	var p domain.ProxyPolicy
	var dev string
	_, line, found := strings.Cut(string(data), sourceMarker)
	if !found {
		return nil
	}
	if _, err := fmt.Sscan(line, &p.Fwmark, &p.Table, &dev); err != nil || domain.ValidateTunDevice(dev) != nil || p.Table <= 0 || p.Fwmark <= 0 {
		return fmt.Errorf("来源控制路由记录无效")
	}
	if err := removeGatewayProxyArtifacts(snap); err != nil {
		return err
	}
	rules, err := runProxyFirewall(false, []string{"ip", "-4", "rule", "show"}, "")
	if err != nil {
		return err
	}
	table := fmt.Sprint(p.Table)
	if sourceRulePresent(rules, &p) {
		if err := runOp(false, []string{"ip", "-4", "rule", "del", "fwmark", fmt.Sprintf("%#x", p.Fwmark), "lookup", table, "prio", fmt.Sprint(proxyPrio)}); err != nil {
			return err
		}
	}
	if routes, err := runProxyFirewall(false, []string{"ip", "-4", "route", "show", "table", table, "default", "dev", dev}, ""); err == nil && strings.HasPrefix(routes, "default ") {
		return runOp(false, []string{"ip", "-4", "route", "del", "default", "dev", dev, "table", table})
	}
	return nil
}

// Keep the existing mark -> table mapping in place on refresh. Deleting it
// before re-adding it can leak traffic into main between the two operations.
func sourceRulePresent(text string, p *domain.ProxyPolicy) bool {
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 7 && f[0] == fmt.Sprint(proxyPrio)+":" && f[1] == "from" && f[2] == "all" && f[3] == "fwmark" && f[4] == fmt.Sprintf("%#x", p.EffectiveFwmark()) && f[5] == "lookup" && f[6] == fmt.Sprint(p.EffectiveTable()) {
			return true
		}
	}
	return false
}

// Submit the refreshed target set and classifier in a single nft transaction.
// Source-only edits reuse the live set (including answers added by dnsmasq).
func applySourceBatch(home, set string, cmds []routeCmd, p *domain.ProxyPolicy, sourceOnly bool) error {
	batch, rest := SplitNftCmds(cmds)
	if batch == "" {
		return fmt.Errorf("未生成 nft 来源策略")
	}
	run := func(argv []string, in string) (string, error) { return runProxyFirewall(false, argv, in) }
	if _, err := run([]string{"nft", "-c", "-f", "-"}, set+batch); err != nil {
		return err
	}
	rules, err := run([]string{"ip", "-4", "rule", "show"}, "")
	if err != nil {
		return err
	}
	present := sourceRulePresent(rules, p)
	for _, c := range rest {
		// A source edit replays the nft artifact, but must not restart
		// DNS, change sysctls, or reinstall unrelated host routes.
		if sourceOnly && !(len(c.argv) > 3 && c.argv[0] == "ip" && (c.argv[1] == "rule" || c.argv[1] == "route" && c.argv[3] == "default")) {
			continue
		}
		if len(c.argv) > 3 && c.argv[0] == "ip" && c.argv[1] == "rule" && c.argv[3] == "fwmark" {
			if c.argv[2] == "del" || present {
				continue
			}
		}
		if err := runOp(false, c.argv); err != nil && !c.optional {
			return err
		}
	}
	if err := installSourceBatch(home, batch, func(argv []string, in string) (string, error) {
		if set != "" {
			return run([]string{"nft", "-f", "-"}, set+batch)
		}
		return run(argv, in)
	}); err != nil {
		return err
	}
	if set != "" {
		if err := writeFirewallArtifact(FirewallProxySetNftPath(home), []byte(set), 0644); err != nil {
			return err
		}
	}
	return nil
}

// Dynamic DNS answers may already be inside a static interval. nft rejects
// overlapping intervals when loading the entire set in one transaction.
func withSourceAnswers(set string, answers []string) string {
	if set == "" || len(answers) == 0 {
		return set
	}
	covered := make(map[netip.Prefix]bool)
	for _, line := range strings.Split(set, "\n") {
		raw, ok := strings.CutPrefix(line, "add element ip mynet_proxy mynet_proxy { ")
		if !ok {
			continue
		}
		raw = strings.TrimSuffix(raw, " }")
		if addr, err := netip.ParseAddr(raw); err == nil {
			covered[netip.PrefixFrom(addr, 32)] = true
		} else if prefix, err := netip.ParsePrefix(raw); err == nil {
			covered[prefix.Masked()] = true
		}
	}
	var b strings.Builder
	b.WriteString(set)
next:
	for _, raw := range answers {
		addr, err := netip.ParseAddr(raw)
		if err != nil || !addr.Is4() {
			continue
		}
		for n := 32; n >= 0; n-- {
			if covered[netip.PrefixFrom(addr, n).Masked()] {
				continue next
			}
		}
		covered[netip.PrefixFrom(addr, 32)] = true
		fmt.Fprintf(&b, "add element ip mynet_proxy mynet_proxy { %s }\n", addr)
	}
	return b.String()
}
