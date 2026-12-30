//go:build linux && !android

package mynet

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"github.com/mynet-club/mynet_agent/shared/config"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

type sgBaseline struct {
	Migration string
	Message   string
	Digest    string
	Client    bool
	DNS       HostDNSEnv
	Explicit  bool
}

func sgImport(st *domain.ProxyIntentState, dns *domain.GatewayDNSConfig, env HostDNSEnv) (domain.GatewayIntent, sgBaseline) {
	g := domain.DefaultGatewayIntent()
	b := sgBaseline{Migration: "fresh", DNS: env, Message: "请选择设备或设备组，再试用智能分流"}
	b.Digest = sgHash([]any{st.Local, st.Cloud, st.SourceACL, dns, env})
	var embedded *domain.GatewayDNSConfig
	local := st.Local
	// A pre-permission cloud record can still be the effective client.
	if local == nil && st.Cloud != nil && !st.HasCloudExitRecord() {
		local = st.Cloud
	}
	if local != nil {
		p := local.Policy
		b.Client = p.Enabled && p.IsClientLike()
		if b.Client {
			g.Enabled = true
			g.DefaultPolicy = "smart"
		}
		b.Migration = "compatible"
		b.Message = "沿用原地区、名单和出口顺序及权重"
		if p.DNS != nil {
			embedded = p.DNS.Gateway
			d := p.DNS
			if d.Mode != "" && d.Mode != "off" && d.Mode != "none" || d.Server != "" || d.RedirectTarget != "" || len(d.PeerServers)+len(d.SmartServers)+len(d.DomesticServers) > 0 || d.Hijack != "" && d.Hijack != "off" {
				b.Migration, b.Message = "legacy", "原有节点或自定义 DNS 链继续生效，可在兼容设置中管理"
			}
		}
		if p.DomainRules != nil && !reflect.DeepEqual(*p.DomainRules, domain.ProxyDomainRules{}) {
			g.DNS.Mode = "preserve"
			b.Message = "沿用原地区、域名名单和出口权重，保留原解析链"
		}
		if p.Table != 0 && p.Table != 200 {
			b.Migration, b.Message = "legacy", "继续使用原策略路由表，可在兼容设置中管理"
		}
		if p.FullTunnel || p.DoHMode == "tunnel" {
			b.Migration = "legacy"
			b.Message = "原全隧道或强制解析隧道继续运行，可在兼容设置中管理"
		}
		if p.Enabled && !b.Client {
			b.Migration = "legacy"
			b.Message = "当前仅提供出口，请先配置可使用的出口"
		}
	}
	if dns != nil && embedded != nil && !reflect.DeepEqual(sgNormalizedDNS(*dns), sgNormalizedDNS(*embedded)) {
		b.Migration = "legacy"
		b.Message = "本机和策略中的解析设置不同，保留原链，请先核对上游"
	}
	if dns == nil {
		dns = embedded
	}
	if dns != nil {
		b.Explicit = true
		if dns.Validate() != nil || embedded != nil && embedded.Validate() != nil {
			b.Migration, b.Message = "blocked", "原解析配置无效，已停止覆盖"
			return g, b
		}
		if dns.EffectiveMode() == domain.GatewayDNSPassthrough {
			g.DNS.Mode = "preserve"
		} else {
			if g.DNS.Mode != "preserve" {
				g.DNS.Mode = "managed"
			}
			g.DNS.Local = dns.DirectUpstreams
			g.DNS.Trusted = dns.CleanUpstreams
			if dns.EffectiveUpstreamMode() == domain.GatewayDNSUpstreamAll || len(dns.DirectUpstreams)+len(dns.CleanUpstreams)+len(dns.UnifiedUpstreams) > 0 || dns.EffectiveListenAddr() != domain.GatewayDNSListenDefault {
				b.Migration = "legacy"
				b.Message = "原有指定上游继续生效，尚不能证明过滤和解析行为一致"
			}
		}
		if b.Migration == "fresh" {
			b.Migration = "compatible"
			b.Message = "保留原有解析偏好"
		}
	}
	if env.MynetTakeover && b.Migration == "fresh" {
		b.Migration, b.Message = "legacy", "检测到原 DNS 接管配置，保留原解析链"
	}
	if st.SourceACL != nil && b.Migration == "fresh" {
		b.Migration, b.Message = "compatible", "保留已停用的来源规则"
	}
	if st.SourceACL != nil && st.SourceACL.Enabled {
		b.Migration = "legacy"
		b.Message = "原来源规则继续按顺序匹配，可在兼容设置中管理"
	}
	return g, b
}
func sgNormalizedDNS(d domain.GatewayDNSConfig) domain.GatewayDNSConfig {
	d.Mode, d.ListenAddr, d.UpstreamMode = d.EffectiveMode(), d.EffectiveListenAddr(), d.EffectiveUpstreamMode()
	if len(d.DirectUpstreams) == 0 {
		d.DirectUpstreams = nil
	}
	if len(d.CleanUpstreams) == 0 {
		d.CleanUpstreams = nil
	}
	if len(d.UnifiedUpstreams) == 0 {
		d.UnifiedUpstreams = nil
	}
	return d
}

func sgPluginBaseline(b sgBaseline, cfg *domain.PluginConfig, hasLocal bool) sgBaseline {
	pp, e := domain.DecodePluginProxy(cfg)
	if e != nil {
		b.Migration, b.Message = "blocked", "无法读取原出口配置，已停止覆盖"
		return b
	}
	b.Digest = sgHash([]any{b.Digest, cfg.Enabled, pp})
	if b.Migration == "blocked" || b.Migration == "legacy" {
		return b
	}
	// The installer seeds MATCH,DIRECT even on untouched devices.
	customRules := len(pp.Rules) > 0 && !(len(pp.Rules) == 1 && pp.Rules[0] == "MATCH,DIRECT")
	if len(pp.Groups) > 0 || customRules || cfg.Enabled && !hasLocal && len(pp.EffectiveExits()) == 0 {
		b.Migration, b.Message = "legacy", "保留原插件线路和目的地规则，可在兼容设置中管理"
	} else if !hasLocal && len(pp.Exits) > 0 {
		b.Migration, b.Message = "compatible", "保留原插件的出口顺序、权重和启用上限"
	}
	return b
}

func sgReadProxy() (*domain.ProxyIntentState, error) {
	return config.ReadProxyIntent(ProxyStateDir())
}
func (c *sgContext) loadBaseline() {
	st, err := sgReadProxy()
	var dns *domain.GatewayDNSConfig
	if _, e := os.Stat(gatewayDNSConfigPath()); e == nil {
		d, e := LoadGatewayDNSConfig()
		if e != nil {
			err = e
		}
		dns = &d
	} else if !os.IsNotExist(e) {
		err = e
	}
	if err != nil || st == nil {
		c.base = sgBaseline{Migration: "blocked", Message: "无法读取原配置，已停止覆盖"}
		return
	}
	g, b := sgImport(st, dns, DetectHostDNSEnv())
	// An interrupted installer can leave only the Lua source. Do not start
	// default DNS interception until the legacy intent is durably adopted.
	if st.Local == nil || localIsBareStub(&st.Local.Policy) {
		if raw, e := os.ReadFile(legacyProxyConfPath(utils.GetMyNetHome())); e == nil {
			p, parseErr := proxyPolicyFromLegacyConf(raw)
			if parseErr != nil {
				b.Migration, b.Message = "blocked", "原分流配置不完整，已停止覆盖"
			} else {
				copyState := *st
				copyState.Local = &domain.StampedProxyPolicy{Policy: *p}
				g, b = sgImport(&copyState, dns, b.DNS)
				if b.Migration != "blocked" {
					b.Migration, b.Message = "legacy", "保留原分流配置，请先完成旧版配置迁移"
				}
			}
		} else if !os.IsNotExist(e) {
			b.Migration, b.Message = "blocked", "无法读取原分流配置，已停止覆盖"
		}
	}
	if base, _, e := activePluginBase(); e == nil {
		if cfg, e := loadPluginAt(base, domain.PluginNameProxy); e == nil {
			b = sgPluginBaseline(b, cfg, st.Local != nil)
		} else if !os.IsNotExist(e) {
			b.Migration, b.Message = "blocked", "无法读取原插件，已停止覆盖"
		}
	} else {
		b.Migration, b.Message = "blocked", "无法确定原插件目录，已停止覆盖"
	}
	c.base = b
	if c.state.Revision == 0 && c.state.Trial == nil {
		c.state.Active = g
	}
}
func (c *sgContext) gatewayStatus(ready bool) map[string]any {
	b := c.base
	protection := "off"
	if ready {
		protection = "limited"
		if len(c.lans) > 0 && sgNF("list", "table", "inet", "mynet_gateway_dns") == nil {
			protection = "ready"
		}
	} else if c.state.Revision > 0 || c.state.Trial != nil {
		protection = "limited"
	}
	if c.state.Trial != nil && c.state.Trial.Phase == "recovering" {
		b.Migration = "blocked"
		b.Message = "恢复尚未完成，请检查网关服务"
	}
	// Menu ownership is independent of transient DNS health. Until the
	// first commit, edits to the original engine still take the shared lock.
	editable := c.state.Revision == 0 && c.state.Trial == nil && (b.Migration == "compatible" || b.Migration == "legacy")
	unified := b.Migration == "fresh" || b.Migration == "compatible"
	return map[string]any{"fixed_exit_supported": sgPinDriver(findGnbBin()), "external_dns": sgExternalDNS(), "migration": b.Migration, "message": b.Message, "unified": unified, "compatibility_editor": editable, "dns_protection": protection, "resolver": b.DNS.Kind, "baseline_id": b.Digest}
}
func sgPolicy(g domain.GatewayIntent, id string) domain.GatewayAccessPolicy {
	if !g.Enabled {
		return domain.GatewayAccessPolicy{Scope: "local", Exit: domain.GatewayExit{Mode: "none"}}
	}
	p, _ := g.Policy(id)
	p.ID = ""
	return p
}
func (c *sgContext) impact(g domain.GatewayIntent) ([]string, string, []string) {
	a := c.state.Active
	ids := map[string]bool{}
	for _, d := range c.devices {
		// Neighbor discovery also sees upstream infrastructure. Only live
		// bindings can inherit policy. Explicit assignments below must still
		// participate even when their identity cannot be verified.
		if d.Verified && !d.Conflict && d.ValidUntil > c.now {
			ids[d.DeviceID] = true
		}
	}
	for _, x := range append(append([]domain.GatewayAssignment{}, a.Assignments...), g.Assignments...) {
		ids[x.DeviceID] = true
	}
	changed, w := []string{}, []string{}
	toggled := a.Enabled != g.Enabled
	// Without the gateway override, the pre-existing classifier takes over.
	// Even an explicit local override can therefore change forwarding.
	legacyToggle := toggled && c.base.Client
	if toggled {
		if g.Enabled {
			w = append(w, "将启用所选设备的分流方案")
		} else {
			w = append(w, "将停用设备分流，恢复底层线路，基础 DNS 保护继续运行")
		}
	}
	group := false
	ipv6, deny := false, false
	for id := range ids {
		p := sgPolicy(g, id)
		if !legacyToggle && reflect.DeepEqual(sgPolicy(a, id), p) {
			continue
		}
		changed = append(changed, id)
		_, old := a.Policy(id)
		_, next := g.Policy(id)
		group = group || old == "group" || next == "group"
		ipv6 = ipv6 || p.Scope != "local"
		deny = deny || p.Scope == "deny"
	}
	// Turning off a local-only plan still removes the per-source TUN
	// guard. Verify the formerly guarded LAN bindings in that case.
	if toggled && len(changed) == 0 {
		for _, d := range c.devices {
			if d.Verified && !d.Conflict && d.ValidUntil > c.now {
				changed = append(changed, d.DeviceID)
			}
		}
	}
	sort.Strings(changed)
	impact := "unknown"
	if group || len(changed) > 1 {
		impact = "group"
	} else if len(changed) == 1 {
		impact = "device"
	}
	if legacyToggle || !reflect.DeepEqual(sgPolicy(a, ""), sgPolicy(g, "")) {
		impact = "network"
		w = append(w, "全网默认方案改变，后续接入的设备也会受影响")
	}
	if !reflect.DeepEqual(a.DNS, g.DNS) {
		impact = "network"
		w = append(w, "解析设置变更可能影响整个受管网络")
	}
	if c.state.Revision == 0 && c.base.Migration == "compatible" {
		impact = "network"
		w = append(w, "首次接管涉及网关和受管局域网的公共 DNS 保护")
	}
	if ipv6 {
		w = append(w, "所选设备的 IPv6 转发将被阻断")
	}
	if deny {
		w = append(w, "禁止转发也会影响跨网段内网访问")
	}
	if c.base.Client {
		w = append(w, "未覆盖的智能策略沿用原地区和名单分类")
	}
	return changed, impact, w
}
func (c *sgContext) preflight(g domain.GatewayIntent) error {
	if c.base.Migration == "blocked" || c.base.Migration == "legacy" {
		return errors.New(c.base.Message)
	}
	if !g.Enabled {
		return nil
	}
	if len(c.auth) == 0 {
		return errors.New("EXIT_UNAUTHORIZED，请先获取可用出口授权并连接网关")
	}
	if !c.state.Active.Enabled && sgPolicy(g, "").Scope == "local" {
		selected := false
		for _, d := range c.devices {
			if sgPolicy(g, d.DeviceID).Scope != "local" && d.Verified && !d.Conflict && d.ValidUntil > c.now {
				selected = true
			}
		}
		if !selected {
			return errors.New("请选择已接入的设备或设备组")
		}
	}
	if ok, why := GNBProxySupported(); !ok {
		return errors.New("EXIT_PIN_UNSUPPORTED，请更新网关驱动：" + why)
	}
	if sgNeedsPins(g) && !sgPinDriver(findGnbBin()) {
		return domain.ErrPinUnsupported
	}
	if g.DNS.Mode == "auto" {
		if name := sgExternalDNS(); name != "" {
			return errors.New("检测到 " + name + "，请保留原解析链或确认托管解析")
		}
	}
	return nil
}

func sgExternalDNS() string {
	entries, _ := os.ReadDir("/proc")
	for _, entry := range entries {
		if !entry.IsDir() || entry.Name()[0] < '0' || entry.Name()[0] > '9' {
			continue
		}
		raw, _ := os.ReadFile("/proc/" + entry.Name() + "/comm")
		switch name := strings.ToLower(strings.TrimSpace(string(raw))); name {
		case "smartdns", "mosdns", "adguardhome":
			return name
		}
	}
	return ""
}

// P2 alone does not implement gateway.pins. Screen out known-old
// binaries before staging any rules. Runtime acknowledgement is still required.
func sgPinDriver(path string) bool {
	// Managed OpenWrt launches a shell wrapper. Check the actual active ELF.
	if resolved, err := filepath.EvalSymlinks(path); err == nil && resolved == "/usr/lib/mynet/bin/gnb" {
		path = "/usr/lib/mynet/current/bin/gnb"
	}
	data, e := os.ReadFile(path)
	return e == nil && bytes.Contains(data, []byte("gateway-pins-v1")) && bytes.Contains(data, []byte("gateway.pins.ack"))
}
func sgNeedsPins(g domain.GatewayIntent) bool {
	if !g.Enabled {
		return false
	}
	for _, p := range g.Policies {
		if p.Exit.NodeID != "" {
			return true
		}
	}
	return false
}
