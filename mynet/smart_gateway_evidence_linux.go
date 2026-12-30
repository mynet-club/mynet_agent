//go:build linux && !android

package mynet

import (
	"fmt"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"time"
)

type sgVerification struct {
	Status  string `json:"status"`
	Message string `json:"message"`
}

func sgSet(id string, a netip.Addr) string { return "v2_" + sgHash(id)[:16] + gatewaySetName(a) }
func observeAnswer(id string, src netip.Addr, ips []string, ttl time.Duration) {
	if !src.Is4() || len(ips) > 64 || ttl < time.Second {
		return
	}
	var rows strings.Builder
	for _, ip := range ips {
		a, e := gatewaySource(ip)
		if e != nil || a.IsPrivate() {
			continue
		}
		fmt.Fprintf(&rows, "add element inet mynet_gateway_dns %s { %s timeout %ds }\n", "ans_"+sgSet(id, src), a, min(ttl/time.Second, 60))
	}
	if rows.Len() > 0 {
		_, _ = runProxyFirewall(false, []string{"nft", "-f", "-"}, rows.String()) // GUARD-OK trial-only DNS evidence in bounded per-source nft set
	}
}

// A DNS-wide change also needs evidence from devices whose routing did not change.
func (c *sgContext) targets(g domain.GatewayIntent) []domain.GatewayDevice {
	ids, _, _ := c.impact(g)
	global := !reflect.DeepEqual(c.state.Active.DNS, g.DNS) || c.state.Revision == 0 && c.base.Migration == "compatible"
	selected := map[string]bool{}
	for _, id := range ids {
		selected[id] = true
	}
	var out []domain.GatewayDevice
	for _, d := range c.devices {
		if selected[d.DeviceID] || global && d.Verified && !d.Conflict && d.ValidUntil > c.now {
			out = append(out, d)
		}
	}
	return out
}

func (c *sgContext) metadataOnly(g domain.GatewayIntent) bool {
	ids, scope, _ := c.impact(g)
	return len(ids) == 0 && scope == "unknown" && g.Enabled == c.state.Active.Enabled
}

// Only require the DNS answer set for paths which the gateway actually
// resolves. Unmanaged local traffic must instead establish a fresh flow.
func (c *sgContext) directTrial(g domain.GatewayIntent, id string) bool {
	return sgPolicy(g, id).Scope == "local" && g.DNS.Mode != "managed" && reflect.DeepEqual(c.state.Active.DNS, g.DNS)
}

func (c *sgContext) observeRules(b *strings.Builder, dp SmartDNSPlan) {
	t := c.state.Trial
	if dp.Trial == "" || t == nil || t.ID != dp.Trial || t.Phase == "recovering" {
		return
	}
	if c.metadataOnly(t.Candidate) {
		return
	}
	fmt.Fprintln(b, "add chain inet mynet_gateway_dns evidence { type filter hook forward priority 110; policy accept; }")
	tun := strconv.Quote(hookTunDevice())
	for _, d := range c.targets(t.Candidate) {
		if !d.Verified || d.Conflict || d.ValidUntil <= c.now || !gatewayDeviceName.MatchString(d.LANID) {
			continue
		}
		for _, ip := range d.Addresses {
			a, e := gatewaySource(ip)
			if e != nil {
				continue
			}
			src, exists := dp.Sources[ip]
			if !exists || src.Deny {
				continue
			} // deny uses the actual guard verdict
			name := sgSet(dp.Trial, a)
			direction, out := "iifname "+tun, "oifname "+tun
			if src.Scope == "local" {
				direction, out = "iifname != "+tun, "oifname != "+tun
			}
			mac, e := net.ParseMAC(d.MAC)
			if e != nil || len(mac) != 6 {
				continue
			}
			// Only a new flow started after this trial's DNS answer can
			// establish evidence. An old connection to a shared IP cannot.
			filter := ""
			if c.directTrial(t.Candidate, d.DeviceID) {
				name = "flow_" + name
			} else {
				fmt.Fprintf(b, "add set inet mynet_gateway_dns ans_%s { type ipv4_addr; flags timeout; size 128; }\n", name)
				filter = "ip daddr @ans_" + name + " "
			}
			fmt.Fprintf(b, "add set inet mynet_gateway_dns %s { type ipv4_addr . inet_proto . inet_service . inet_service; flags dynamic,timeout; timeout 60s; size 128; }\n", name)
			fmt.Fprintf(b, "add rule inet mynet_gateway_dns evidence iifname %q ether saddr %s ip saddr %s %s ct direction original ct state new meta l4proto { tcp, udp } th dport != 53 ip daddr != { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } %sadd @%s { ip daddr . meta l4proto . th sport . th dport }\n", d.LANID, mac, ip, out, filter, name)
			fmt.Fprintf(b, "add rule inet mynet_gateway_dns evidence ct direction reply ct state established %s oifname %q ip daddr %s meta l4proto { tcp, udp } ip saddr . meta l4proto . th dport . th sport @%s counter\n", direction, d.LANID, ip, name)
		}
	}
}

func (c *sgContext) verification() sgVerification {
	t := c.state.Trial
	if t == nil {
		if c.state.Result == "reverted" && c.state.RevertReason != "" {
			return sgVerification{"reverted", c.state.RevertReason}
		}
		return sgVerification{"unknown", "尚未验证"}
	}
	if t.Phase != "pending" || c.now >= t.Deadline || c.fingerprint(t.Candidate) != t.Plan {
		return sgVerification{"failed", "试用已过期或配置已变化，请重新预览"}
	}
	p, e := ReadSmartDNSPlan()
	if e != nil || p.Trial != t.ID || p.Until != t.Deadline {
		return sgVerification{"failed", "解析服务版本不匹配"}
	}
	h, err := LoadSmartDNSStatus()
	if err != nil || !h.Ready || h.Generation != p.Generation {
		return sgVerification{"waiting", "等待解析服务加载本次试用方案"}
	}
	// Compare all bindings, including DNS aliases and authorization changes.
	// This confirms the plan only. The TUN cannot identify the remote exit.
	_, expected, err := c.compile(t.Candidate)
	if err != nil || !reflect.DeepEqual(expected.Sources, p.Sources) {
		return sgVerification{"failed", "设备身份、出口授权或解析方案已变化，请重新预览"}
	}
	return c.checkEvidence(p, func(args ...string) (string, error) {
		return runProxyFirewall(false, append([]string{"nft", "list"}, args...), "")
	})
}

// Match the exact terminal IPv4 drop emitted by gatewayCompile, never a
// MAC mismatch, IPv6 guard or a missing reply. The guard is recreated in
// the trial's atomic routing transaction before publishing the DNS plan.
func sgDropped(raw, lan, ip string) bool {
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) != 11 || strings.Join(f[:7], " ") != "iifname "+strconv.Quote(lan)+" ip saddr "+ip+" counter packets" || f[8] != "bytes" || f[10] != "drop" {
			continue
		}
		n, e := strconv.ParseUint(f[7], 10, 64)
		size, err := strconv.ParseUint(f[9], 10, 64)
		if e == nil && err == nil && n > 0 && size > 0 {
			return true
		}
	}
	return false
}
func sgReturned(raw, name string) bool {
	for _, line := range strings.Split(raw, "\n") {
		before, n, found := strings.Cut(line, "counter packets ")
		if !found || !strings.HasSuffix(before, " @"+name+" ") || !strings.Contains(before, "ct direction reply ") {
			continue
		}
		fields := strings.Fields(n)
		if len(fields) != 3 || fields[1] != "bytes" || !strings.Contains(before, "ct state established ") {
			continue
		}
		v, e := strconv.ParseUint(fields[0], 10, 64)
		size, err := strconv.ParseUint(fields[2], 10, 64)
		if e == nil && err == nil && v > 0 && size > 0 {
			return true
		}
	}
	return false
}

func (c *sgContext) checkEvidence(p SmartDNSPlan, list func(...string) (string, error)) sgVerification {
	t := c.state.Trial
	if t == nil || p.Trial == "" || p.Trial != t.ID || t.Phase != "pending" || c.now >= t.Deadline || c.fingerprint(t.Candidate) != t.Plan {
		return sgVerification{"failed", "试用已过期或配置已变化，请重新预览"}
	}
	g := t.Candidate
	if c.metadataOnly(g) {
		return sgVerification{"verified", "仅配置资料变更，已核对方案，未验证网络流量"}
	}
	targets := c.targets(g)
	if len(targets) == 0 {
		return sgVerification{"waiting", "等待受影响设备接入"}
	}
	// A missing explicit assignment must not silently disappear when
	// another affected device supplies all its evidence.
	ids, _, _ := c.impact(g)
	present := make(map[string]bool, len(targets))
	for _, d := range targets {
		present[d.DeviceID] = true
	}
	for _, id := range ids {
		if !present[id] {
			return sgVerification{"waiting", "等待受影响设备重新接入并确认身份"}
		}
	}
	var guard, raw string
	var haveGuard, haveRaw bool
	for _, d := range targets {
		if !d.Verified || d.Conflict || d.ValidUntil <= c.now {
			return sgVerification{"waiting", "等待确认受影响设备身份"}
		}
		deny := sgPolicy(g, d.DeviceID).Scope == "deny"
		direct := c.directTrial(g, d.DeviceID)
		var e error
		if deny && !haveGuard {
			guard, e = list("chain", "inet", "mynet_gateway", "guard")
			haveGuard = true
		}
		if !deny && !haveRaw {
			raw, e = list("chain", "inet", "mynet_gateway_dns", "evidence")
			haveRaw = true
		}
		if e != nil {
			return sgVerification{"failed", "无法读取试用流量"}
		}
		ok, dns := false, false
		for _, ip := range d.Addresses {
			a, e := gatewaySource(ip)
			if e != nil {
				continue
			}
			src, exists := p.Sources[ip]
			if !exists || src.Deny != deny {
				continue
			}
			if d.BindingEpoch != "" {
				policy, _ := g.Policy(d.DeviceID)
				if !g.Enabled {
					policy = domain.GatewayAccessPolicy{Scope: "local"}
				}
				if src.View != sgHash([]any{c.scope, d.BindingEpoch, policy}) || !deny && src.Scope != policy.Scope {
					return sgVerification{"failed", "设备身份或分流方案已变化，请重新预览"}
				}
			}
			if deny {
				ok = sgDropped(guard, d.LANID, ip)
			} else {
				name := sgSet(t.ID, a)
				if direct {
					name = "flow_" + name
				}
				ok = sgReturned(raw, name)
				if !ok && !direct {
					set, _ := list("set", "inet", "mynet_gateway_dns", "ans_"+name)
					dns = dns || strings.Contains(set, "elements =")
				}
			}
			if ok {
				break
			}
		}
		if !ok {
			if deny {
				return sgVerification{"waiting", "请从受限设备尝试转发访问，等待拒绝规则命中"}
			}
			if direct {
				return sgVerification{"waiting", "请从设备新建外网连接，等待本地线路业务回程"}
			}
			if dns {
				return sgVerification{"waiting", "已收到解析，请检查设备网关并访问目标网站"}
			}
			return sgVerification{"waiting", "等待设备解析和业务回程，请检查设备 DNS 与网关"}
		}
	}
	if haveGuard && haveRaw {
		return sgVerification{"verified", "已观察到拒绝命中和其他设备的业务回程，实际出口身份未核实"}
	}
	if haveGuard {
		return sgVerification{"verified", "已观察到所选设备的转发拒绝命中"}
	}
	return sgVerification{"verified", "已观察到所选设备的业务回程，实际出口身份未核实"}
}
