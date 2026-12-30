//go:build linux && !android

package mynet

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

func init() {
	smartWireDialControl = func(network, address string, c syscall.RawConn) error {
		_ = c.Control(func(fd uintptr) {
			// Best-effort SO_MARK: requires CAP_NET_ADMIN in production;
			// ignore EPERM in unprivileged unit test environments.
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, smartDNSBypassMark)
		})
		return nil
	}
}

func smartGatewayGnbConfDir(preferred string) (string, error) {
	if preferred == "" {
		if form, id := utils.ActiveNodeInfo(); id != "" {
			if p, err := utils.NodeRuntimePath(form, id); err == nil {
				preferred = p
			}
		}
	}
	if preferred != "" {
		if _, err := os.Stat(filepath.Join(preferred, "node.conf")); err == nil {
			return preferred, nil
		}
	}
	if proj, err := utils.ActiveRunProjectionPath(); err == nil && proj != "" {
		if _, err := os.Stat(filepath.Join(proj, "node.conf")); err == nil {
			return proj, nil
		}
		if preferred == "" {
			return proj, nil
		}
	}
	if preferred != "" {
		return preferred, nil
	}
	return utils.ActiveRunProjectionPath()
}

func (c *sgContext) compile(g domain.GatewayIntent) (GatewayRoutingPlan, SmartDNSPlan, error) {
	dir, e := smartGatewayGnbConfDir(c.dir)
	rp := GatewayRoutingPlan{ConfDir: dir, Fwmark: domain.DefaultProxyFwmark, Authorized: c.auth, DNSPins: map[string]string{}}
	dp := SmartDNSPlan{Generation: 1, Listen: "0.0.0.0:15353", ProtectedListen: "0.0.0.0:15354", AllowLocal: true, Local: g.DNS.Local, Trusted: g.DNS.Trusted, PrivateDomains: g.DNS.PrivateDomains, Sources: map[string]SmartDNSSource{}}
	if e != nil {
		return rp, dp, e
	}
	for _, lan := range c.lans {
		if !gatewayDeviceName.MatchString(lan) {
			return rp, dp, domain.ErrSourceAmbiguous
		}
		dev, err := net.InterfaceByName(lan)
		if err != nil {
			return rp, dp, err
		}
		addrs, err := dev.Addrs()
		if err != nil {
			return rp, dp, err
		}
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && p.Addr().IsPrivate() && p.Bits() >= 8 {
				dp.ProtectedLAN = append(dp.ProtectedLAN, p.Masked().String())
			}
		}
	}
	if env := DetectHostDNSEnv(); env.PrivateUpstream != "" && !env.MynetTakeover {
		dp.PrivateUpstreams = []string{env.PrivateUpstream}
	}
	if g.Enabled {
		rp.TunDevice = hookTunDevice()
		st, err := sgReadProxy()
		if err != nil {
			return rp, dp, err
		}
		var policy *domain.ProxyPolicy
		if eff := st.Effective(); eff != nil {
			policy = &eff.Policy
		}
		if !c.base.Client {
			policy = &domain.ProxyPolicy{Enabled: true, Role: "client", Exits: c.exits}
			for _, d := range c.devices {
				if sgPolicy(g, d.DeviceID).Scope == "smart" {
					rp.SmartPrefixes, e = sgPrefixes()
					if e != nil {
						return rp, dp, e
					}
					break
				}
			}
		}
		if policy == nil || !policy.IsClientLike() || !policy.Enabled || policy.FullTunnel || policy.DoHMode == "tunnel" {
			return rp, dp, errors.New("请先启用网关客户端和可用出口，并关闭全隧道与强制 DoH 隧道")
		}
		if st != nil && st.SourceACL != nil && st.SourceACL.Enabled {
			return rp, dp, errors.New("已有来源访问规则，需先确认迁移，不能自动覆盖")
		}
		rp.Fwmark = policy.EffectiveFwmark()
	}
	return c.compileSources(g, rp, dp)
}

func sgStrictSource(p domain.GatewayAccessPolicy) bool {
	return p.Exit.NodeID != "" || p.Scope == "deny" || p.Scope == "all_external" || p.Scope == "except_list" || p.Scope == "only_list"
}

func (c *sgContext) compileSources(g domain.GatewayIntent, rp GatewayRoutingPlan, dp SmartDNSPlan) (GatewayRoutingPlan, SmartDNSPlan, error) {
	var e error
	exits := map[string]string{}
	for _, d := range c.devices {
		p, _ := g.Policy(d.DeviceID)
		if !g.Enabled {
			p = domain.GatewayAccessPolicy{Scope: "local"}
		}
		id := p.Exit.NodeID
		invalid := d.Conflict || !d.Verified || d.ValidUntil <= c.now
		if invalid && !sgStrictSource(p) {
			continue
		}
		for _, addr := range d.Addresses {
			if _, ok := dp.Sources[addr]; ok {
				return rp, dp, domain.ErrSourceAmbiguous
			}
			r := GatewayRoute{Source: addr, LAN: d.LANID, MAC: d.MAC, Scope: p.Scope, Exit: id}
			v := SmartDNSSource{View: sgHash([]any{c.scope, d.BindingEpoch, p}), Scope: p.Scope, Trusted: p.Scope == "all_external" || p.Scope == "except_list" || p.Scope == "smart" && id != ""}
			if invalid || p.Scope == "deny" || id != "" && !c.auth[id] {
				r.Deny = true
				r.Exit = ""
				v.Deny = true
				v.Scope = ""
			} else if id != "" {
				if exits[id] == "" {
					exits[id] = fmt.Sprintf("198.18.254.%d", 1+len(exits))
				}
				v.Bind = exits[id]
				rp.DNSPins[v.Bind] = id
			}
			for _, target := range p.Targets {
				if _, e := netip.ParseAddr(target); e == nil || strings.Contains(target, "/") {
					r.Targets = append(r.Targets, target)
				} else if p.Scope == "except_list" {
					v.Direct = append(v.Direct, target)
				} else {
					v.Proxied = append(v.Proxied, target)
				}
			}
			if g.Enabled {
				rp.Routes = append(rp.Routes, r)
			}
			dp.Sources[addr] = v
		}
	}
	if g.DNS.Mode == "preserve" && g.Enabled {
		for _, r := range rp.Routes {
			if r.Exit != "" || r.Scope == "only_list" || r.Scope == "except_list" {
				return rp, dp, errors.New("DNS_VIEW_UNSUPPORTED，固定出口或指定名单需要自动或托管解析")
			}
		}
	}
	if _, _, e = gatewayCompile(rp); e != nil {
		return rp, dp, e
	}
	return rp, dp, dp.Validate()
}

func (c *sgContext) dnsRules(g domain.GatewayIntent, dp SmartDNSPlan) string {
	var b strings.Builder
	b.WriteString(gatewayReset("mynet_gateway_dns"))
	b.WriteString("add table inet mynet_gateway_dns\n")
	for _, hook := range []string{"prerouting", "output"} {
		fmt.Fprintf(&b, "add chain inet mynet_gateway_dns %s { type nat hook %s priority -105; policy accept; }\n", hook, hook)
	}
	b.WriteString("add chain inet mynet_gateway_dns guard { type filter hook input priority -120; policy accept; }\n")
	rule := func(chain, body string) { fmt.Fprintf(&b, "add rule inet mynet_gateway_dns %s %s\n", chain, body) }
	clean := map[string]bool{}
	for _, s := range append(loadCleanDNSList(), builtinCleanDNSList...) {
		if ip, e := netip.ParseAddr(s); e == nil && ip.Is4() && ip.IsGlobalUnicast() {
			clean[ip.String()] = true
		}
	}
	var ips []string
	for s := range clean {
		ips = append(ips, s)
	}
	sort.Strings(ips)
	// Never intercept smartDNSRuntime's own outbound upstream probes/forwards
	// or fixed-exit bound DNS traffic (198.18.254.0/24 routed into TUN).
	rule("output", fmt.Sprintf("meta mark 0x%x return", smartDNSBypassMark))
	rule("output", "ip saddr 198.18.254.0/24 return")
	var protected string
	if len(ips) > 0 {
		protected = "ip daddr { " + strings.Join(ips, ", ") + " } meta l4proto { udp, tcp } th dport 53 redirect to :15354"
		rule("output", protected)
	}
	ports := "meta l4proto { udp, tcp } th dport { 15353, 15354 }"
	rule("guard", "iifname \"lo\" "+ports+" return")
	if protected != "" {
		for _, lan := range c.lans {
			entry := "iifname " + strconv.Quote(lan) + " "
			rule("prerouting", entry+protected)
		}
	}
	// The private listener is selected only for authenticated LAN bindings.
	for _, dev := range c.devices {
		for _, a := range dev.Addresses {
			src, ok := dp.Sources[a]
			if !ok {
				continue
			}
			if _, e := net.ParseMAC(dev.MAC); e != nil {
				continue
			}
			base := "iifname " + strconv.Quote(dev.LANID) + " ip saddr " + a + " "
			rule("guard", base+"ether saddr != "+dev.MAC+" "+ports+" drop")
			if g.DNS.Mode == "managed" || g.Enabled && g.DNS.Mode == "auto" && src.Scope != "local" {
				rule("prerouting", base+"ether saddr "+dev.MAC+" meta l4proto { udp, tcp } th dport 53 redirect to :15353")
			}
		}
	}
	for _, lan := range c.lans {
		rule("guard", "iifname "+strconv.Quote(lan)+" "+ports+" ct status dnat return")
	}
	rule("guard", ports+" counter drop")
	c.observeRules(&b, dp)
	return b.String()
}

func sgNF(args ...string) error {
	_, e := runProxyFirewall(false, append([]string{"nft"}, args...), "")
	return e
}
func (c *sgContext) verify(g domain.GatewayIntent) error {
	h, e := LoadSmartDNSStatus()
	if e != nil || !h.Ready {
		return errors.New("DNS 服务未确认就绪")
	}
	if e = sgNF("list", "table", "inet", "mynet_gateway_dns"); e != nil {
		return e
	}
	if g.Enabled {
		rp, _, e := c.compile(g)
		if e != nil {
			return e
		}
		if len(rp.Routes) > 0 {
			if e = sgNF("list", "table", "inet", "mynet_gateway"); e != nil {
				return e
			}
			if e = verifyGatewayPolicyRoute(rp.TunDevice, rp.Fwmark, len(rp.DNSPins) > 0); e != nil {
				return e
			}
			if len(rp.DNSPins) > 0 {
				file := filepath.Join(rp.ConfDir, "gateway.pins")
				_, expected, err := gatewayCompile(rp)
				if err != nil {
					return err
				}
				actual, err := gatewayOldPins(file)
				if err != nil || !maps.Equal(actual, expected) {
					return errors.New("实际出口绑定与试用方案不一致")
				}
				data, _ := os.ReadFile(file)
				ack, _ := os.ReadFile(file + ".ack")
				if f := strings.Fields(string(data)); len(f) < 3 || f[1] != strings.TrimSpace(string(ack)) {
					return errors.New("出口绑定未被驱动确认")
				}
			}
		}
	}
	return nil
}

func sgAliases() (map[string]bool, error) {
	raw, e := runProxyFirewall(false, []string{"ip", "-o", "-4", "addr", "show", "dev", "lo"}, "")
	if e != nil {
		return nil, e
	}
	out := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		for i, f := range fields {
			if f == "inet" && i+1 < len(fields) && strings.HasPrefix(fields[i+1], "198.18.254.") && strings.HasSuffix(fields[i+1], "/32") && strings.Contains(line, "lo:mynetsg") {
				out[strings.TrimSuffix(fields[i+1], "/32")] = true
			}
		}
	}
	return out, nil
}
func (c *sgContext) apply(g domain.GatewayIntent, force bool) error {
	if t := c.state.Trial; t != nil && t.Phase == "recovering" && c.state.Revision == 0 && t.LegacyBaseline {
		if e := cleanupSmartGateway(false); e != nil {
			return e
		}
		if c.state.Projection != nil {
			dir, e := smartGatewayGnbConfDir(c.dir)
			if e != nil {
				return e
			}
			return c.projection(dir, false, true)
		}
		return nil
	}
	rp, dp, e := c.compile(g)
	if e != nil {
		return e
	}
	if len(c.lans) == 0 && !g.Enabled && c.state.Revision == 0 && c.state.Trial == nil {
		return nil
	}
	if t := c.state.Trial; t != nil && t.Phase != "recovering" {
		dp.Trial = t.ID
		dp.Until = t.Deadline
	}
	rules := c.dnsRules(g, dp)
	stamp := filepath.Join(utils.RunRoot(), "smart-gateway.applied")
	hash := sgHash([]any{c.scope, rp, dp, rules})
	if raw, _ := os.ReadFile(stamp); !force && string(raw) == hash && c.verify(g) == nil {
		return nil
	}
	if _, e = runProxyFirewall(false, []string{"nft", "-c", "-f", "-"}, rules); e != nil {
		return e
	}
	_ = os.Remove(stamp)
	aliases, e := sgAliases()
	if e != nil {
		return e
	}
	for ip := range rp.DNSPins {
		if !aliases[ip] {
			if _, e = runProxyFirewall(false, []string{"ip", "addr", "add", ip + "/32", "dev", "lo", "label", "lo:mynetsg"}, ""); e != nil {
				return e
			}
		}
	}
	if !c.base.Client && g.Enabled {
		if e = c.projection(rp.ConfDir, true, true); e != nil {
			return e
		}
	}
	if e = ApplyGatewayRouting(rp); e != nil {
		return e
	}
	if !g.Enabled && c.state.Projection != nil {
		if e = c.projection(rp.ConfDir, false, true); e != nil {
			return e
		}
	}
	dp.Generation = uint64(time.Now().UnixNano())
	if e = c.prepareDNS(rules); e != nil {
		return e
	}
	if e = SaveSmartDNSPlan(dp); e != nil {
		return e
	}
	deadline := time.Now().Add(12 * time.Second)
	for {
		h, err := LoadSmartDNSStatus()
		if err == nil && h.Generation == dp.Generation && h.Ready {
			break
		}
		if time.Now().After(deadline) {
			return errors.New("网关 DNS 启动失败，请检查端口或上游")
		}
		time.Sleep(200 * time.Millisecond)
	}

	if _, e = runProxyFirewall(false, []string{"nft", "-f", "-"}, rules); e != nil { // GUARD-OK smart-gateway dedicated dns nft table writer
		return e
	}
	for ip := range aliases {
		if rp.DNSPins[ip] == "" {
			if _, e = runProxyFirewall(false, []string{"ip", "addr", "del", ip + "/32", "dev", "lo"}, ""); e != nil {
				return e
			}
		}
	}
	if e = c.verify(g); e != nil {
		return e
	}
	return os.WriteFile(stamp, []byte(hash), 0600)
}

// Keep management access and the original resolver while a candidate starts.
// Only the two dedicated ports are guarded until the listener acknowledges.
func (c *sgContext) prepareDNS(rules string) error {
	if sgNF("list", "table", "inet", "mynet_gateway_dns") == nil {
		return nil
	}
	var stage strings.Builder
	for _, line := range strings.Split(rules, "\n") {
		if !strings.Contains(line, "redirect to") {
			stage.WriteString(line + "\n")
		}
	}
	_, e := runProxyFirewall(false, []string{"nft", "-f", "-"}, stage.String()) // GUARD-OK smart-gateway dedicated dns nft staging writer
	return e
}

func retireSmartGateway() error { return cleanupSmartGateway(true) }
func cleanupSmartGateway(removeTakeover bool) error {
	stamp := filepath.Join(utils.RunRoot(), "smart-gateway.applied")
	_, planErr := os.Stat(smartPlanPath())
	if planErr != nil && !os.IsNotExist(planErr) {
		return planErr
	}
	_, stampErr := os.Stat(stamp)
	hasTable := sgNF("list", "table", "inet", "mynet_gateway_dns") == nil
	aliases, aliasErr := sgAliases()
	hasTakeover := false
	if raw, err := os.ReadFile(DefaultGatewayDnsmasqConfPath()); err == nil && strings.HasPrefix(string(raw), gatewayTakeoverMarker) {
		hasTakeover = true
	}
	// A crash can precede the first DNS plan and stamp. Persistent pins
	// and a staged routing table still belong to this transaction.
	dir, dirErr := smartGatewayGnbConfDir("")
	if dirErr != nil && !removeTakeover {
		return dirErr
	}
	hasPins := false
	if dirErr == nil {
		_, e := os.Stat(filepath.Join(dir, "gateway.pins"))
		if e != nil && !os.IsNotExist(e) {
			return e
		}
		hasPins = e == nil
	}
	if removeTakeover && !hasPins && os.IsNotExist(planErr) && os.IsNotExist(stampErr) && !hasTable && len(aliases) == 0 && !hasTakeover && sgNF("list", "table", "inet", "mynet_gateway") != nil && sgNF("list", "table", "inet", "mynet_gateway_hold") != nil {
		return nil
	}
	var firstErr error
	if dir, e := smartGatewayGnbConfDir(""); e == nil {
		if e = ApplyGatewayRouting(GatewayRoutingPlan{ConfDir: dir}); e != nil {
			if removeTakeover && errors.Is(e, domain.ErrPinUnsupported) {
				// GNB is already stopped; still clean up nftables and pins best-effort.
				_, _ = runProxyFirewall(false, []string{"nft", "-f", "-"}, gatewayReset("mynet_gateway")+gatewayReset("mynet_gateway_hold")) // GUARD-OK smart-gateway retire cleanup
				_ = os.Remove(filepath.Join(dir, "gateway.pins"))
				_ = os.Remove(filepath.Join(dir, "gateway.pins.ack"))
			} else {
				firstErr = e
			}
		}
	}
	if hasTable {
		if _, e := runProxyFirewall(false, []string{"nft", "-f", "-"}, gatewayReset("mynet_gateway_dns")); e != nil && firstErr == nil { // GUARD-OK smart-gateway retire cleanup
			firstErr = e
		}
	}
	if e := RemoveSmartDNSPlan(); e != nil && firstErr == nil {
		firstErr = e
	}
	if removeTakeover && hasTakeover {
		if e := RemoveGatewayDnsmasqTakeover(""); e != nil && firstErr == nil {
			firstErr = e
		}
	}
	if aliasErr != nil && firstErr == nil {
		firstErr = aliasErr
	}
	for ip := range aliases {
		if _, e := runProxyFirewall(false, []string{"ip", "addr", "del", ip + "/32", "dev", "lo"}, ""); e != nil && firstErr == nil {
			firstErr = e
		}
	}
	cleanupGatewayDNSPinRule()
	_ = os.Remove(stamp)
	return firstErr
}
