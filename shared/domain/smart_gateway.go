package domain

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

type GatewayIntent struct {
	Enabled       bool                  `json:"enabled"`
	DefaultPolicy string                `json:"default_policy"`
	Groups        []GatewayGroup        `json:"groups"`
	Assignments   []GatewayAssignment   `json:"assignments"`
	Policies      []GatewayAccessPolicy `json:"policies"`
	DNS           GatewayPreferences    `json:"dns"`
}
type GatewayPreferences struct {
	Mode           string   `json:"mode"`
	Local          []string `json:"local"`
	Trusted        []string `json:"trusted"`
	PrivateDomains []string `json:"private_domains"`
}
type GatewayAccessPolicy struct {
	ID      string      `json:"policy_id"`
	Scope   string      `json:"scope"`
	Exit    GatewayExit `json:"exit"`
	Targets []string    `json:"targets"`
}
type GatewayExit struct {
	Mode   string `json:"mode"`
	NodeID string `json:"node_id,omitempty"`
}

func DefaultGatewayIntent() GatewayIntent {
	return GatewayIntent{DefaultPolicy: "local", DNS: GatewayPreferences{Mode: "auto"}, Groups: []GatewayGroup{}, Assignments: []GatewayAssignment{}, Policies: []GatewayAccessPolicy{
		{ID: "local", Scope: "local", Exit: GatewayExit{Mode: "none"}},
		{ID: "smart", Scope: "smart", Exit: GatewayExit{Mode: "auto"}},
		{ID: "deny", Scope: "deny", Exit: GatewayExit{Mode: "none"}},
	}}
}
func GatewayDomainName(s string) bool {
	if len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for _, v := range strings.Split(s, ".") {
		if len(v) == 0 || len(v) > 63 || v[0] == '-' || v[len(v)-1] == '-' {
			return false
		}
		for _, c := range v {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
func (g GatewayIntent) Validate(exits map[string]bool) error {
	if len(g.Policies) > 256 || len(g.DNS.Local) > 8 || len(g.DNS.Trusted) > 8 || len(g.DNS.PrivateDomains) > 64 {
		return fmt.Errorf("配置超过容量限制")
	}
	switch g.DNS.Mode {
	case "auto", "preserve", "managed":
	default:
		return fmt.Errorf("未知 DNS 模式")
	}
	ids := map[string]bool{}
	for _, p := range g.Policies {
		if p.ID == "inherit" || !gatewayObjectID.MatchString(p.ID) || ids[p.ID] {
			return fmt.Errorf("方案编号无效或重复")
		}
		ids[p.ID] = true
		switch p.Scope {
		case "local", "deny":
			if p.Exit.Mode != "none" {
				return fmt.Errorf("本地或拒绝方案不能指定出口")
			}
		case "smart", "only_list", "except_list", "all_external":
			if p.Exit.Mode != "fixed" && p.Exit.Mode != "auto" {
				return fmt.Errorf("请选择出口")
			}
		default:
			return fmt.Errorf("未知访问范围")
		}
		if p.Exit.Mode == "fixed" {
			n, e := strconv.ParseUint(p.Exit.NodeID, 10, 64)
			if e != nil || n == 0 || strconv.FormatUint(n, 10) != p.Exit.NodeID || !exits[p.Exit.NodeID] {
				return ErrExitUnauthorized
			}
		} else if p.Exit.NodeID != "" {
			return fmt.Errorf("仅固定出口可设置节点")
		}
		list := p.Scope == "only_list" || p.Scope == "except_list"
		if len(p.Targets) > 128 || list != (len(p.Targets) > 0) {
			return fmt.Errorf("指定或排除名单需填写 1–128 个目标")
		}
		for _, v := range p.Targets {
			if ip, e := netip.ParseAddr(v); e == nil && ip.Is4() {
				continue
			}
			if prefix, e := netip.ParsePrefix(v); e == nil && prefix.Addr().Is4() && prefix.Bits() > 0 && prefix == prefix.Masked() {
				continue
			}
			if !GatewayDomainName(v) {
				return fmt.Errorf("请填写小写域名、IPv4 或 CIDR")
			}
		}
	}
	if !ids[g.DefaultPolicy] {
		return fmt.Errorf("默认方案不存在")
	}
	return ValidateGatewayGroups(g.Groups, g.Assignments, ids)
}
func (g GatewayIntent) Policy(id string) (GatewayAccessPolicy, string) {
	ref, source := ResolveGatewayPolicy(id, g.DefaultPolicy, g.Groups, g.Assignments)
	for _, p := range g.Policies {
		if p.ID == ref {
			return p, source
		}
	}
	return GatewayAccessPolicy{Scope: "deny"}, source
}
