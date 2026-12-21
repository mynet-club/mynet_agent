package domain

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// SourceACL belongs to the local gateway only. It must never travel in
// ProxyPolicy (cloud writeback) or the driver's proxy.conf.
type SourceACL struct {
	Enabled bool         `json:"enabled"`
	LAN     []string     `json:"lan"`
	Rules   []SourceRule `json:"rules"`
}

type SourceRule struct {
	Action string        `json:"action"`
	All    bool          `json:"all,omitempty"`
	Groups []SourceGroup `json:"groups,omitempty"`
}

// Groups are alternatives. Within one group all specified fields must match.
type SourceGroup struct {
	Addresses []string `json:"addresses,omitempty"`
	MACs      []string `json:"macs,omitempty"`
	Nodes     []string `json:"nodes,omitempty"`
}

var sourceInterface = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)

func (a *SourceACL) Validate() error {
	if a == nil {
		return nil
	}
	if len(a.LAN) > 8 || len(a.Rules) > 64 || (a.Enabled && len(a.Rules) == 0) {
		return fmt.Errorf("来源控制需 1–64 条规则，最多 8 个 LAN 接口")
	}
	seen := map[string]bool{}
	for _, dev := range a.LAN {
		if !sourceInterface.MatchString(dev) || dev == "lo" || seen[dev] {
			return fmt.Errorf("LAN 接口无效或重复：%q", dev)
		}
		seen[dev] = true
	}
	for i, r := range a.Rules {
		switch r.Action {
		case "direct", "proxy", "whitelist", "blacklist", "deny":
		default:
			return fmt.Errorf("第 %d 条策略无效", i+1)
		}
		if r.All {
			if len(r.Groups) != 0 || i != len(a.Rules)-1 || len(a.LAN) == 0 {
				return fmt.Errorf("全部 LAN 来源必须单独作为最后一条规则并指定入口")
			}
			continue
		}
		if len(r.Groups) == 0 || len(r.Groups) > 8 {
			return fmt.Errorf("第 %d 条需要 1–8 个条件组", i+1)
		}
		for _, g := range r.Groups {
			n := len(g.Addresses) + len(g.MACs) + len(g.Nodes)
			if n == 0 || n > 64 {
				return fmt.Errorf("第 %d 条的每组需 1–64 个条件值", i+1)
			}
			if len(g.Nodes) > 0 && len(g.MACs) > 0 {
				return fmt.Errorf("隧道节点没有 LAN MAC，请分组匹配")
			}
			if len(g.Nodes) == 0 && len(a.LAN) == 0 {
				return fmt.Errorf("请指定 LAN 接口")
			}
			for _, s := range g.Addresses {
				if ip, err := netip.ParseAddr(s); err == nil && ip.Is4() {
					continue
				}
				p, err := netip.ParsePrefix(s)
				if err != nil || !p.Addr().Is4() || p.Bits() == 0 || p != p.Masked() {
					return fmt.Errorf("无效 IPv4 地址或网段：%q", s)
				}
			}
			for _, s := range g.MACs {
				m, err := net.ParseMAC(s)
				if err != nil || len(m) != 6 || m[0]&1 != 0 || !strings.EqualFold(m.String(), s) || s == "00:00:00:00:00:00" {
					return fmt.Errorf("无效 MAC：%q", s)
				}
			}
			for _, s := range g.Nodes {
				id, err := strconv.ParseUint(s, 10, 64)
				if err != nil || id == 0 || strconv.FormatUint(id, 10) != s {
					return fmt.Errorf("无效节点 ID：%q", s)
				}
			}
		}
	}
	return nil
}
