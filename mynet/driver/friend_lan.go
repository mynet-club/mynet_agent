package driver

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

// Comments keep the native route map intact. Only a driver that has loaded
// the complete policy can acknowledge it and obtain a forwarding lease.
func renderFriendLAN(g *domain.GnbIntent) (string, error) {
	p := g.FriendLAN
	if p == nil {
		return "", nil
	}
	if _, err := hex.DecodeString(p.Stamp); err != nil || len(p.Stamp) != 64 || len(p.Peers) == 0 {
		return "", fmt.Errorf("invalid friend LAN policy")
	}
	hosts := map[string]string{}
	for _, n := range g.Nodes {
		hosts[n.NodeID] = n.TunAddress
	}
	seen := map[string]bool{}
	var out strings.Builder
	rows := 0
	fmt.Fprintf(&out, "#fl1:%s\n", p.Stamp)
	for _, peer := range p.Peers {
		id, err := strconv.ParseUint(peer.NodeID, 10, 64)
		if err != nil || id == 0 || seen[peer.NodeID] || strconv.FormatUint(id, 10) != peer.NodeID ||
			peer.NodeID == g.Identity.NodeID || hosts[peer.NodeID] != peer.Host {
			return "", fmt.Errorf("invalid friend LAN peer")
		}
		seen[peer.NodeID] = true
		// A peer without a host row must not acquire a forwarding permission.
		addr := "0.0.0.0"
		if peer.Host != "" {
			prefix, err := netip.ParsePrefix(peer.Host)
			if err != nil || !prefix.Addr().Is4() || prefix.Bits() != 32 || prefix.Addr().IsUnspecified() {
				return "", fmt.Errorf("invalid friend host")
			}
			addr = prefix.Addr().String()
		}
		fmt.Fprintf(&out, "#fl1p:%d:h:%s/32\n", id, addr)
		rows++
		for _, scope := range []struct {
			mode string
			nets []string
		}{{"a", peer.Allow}, {"r", peer.Receive}} {
			for _, cidr := range scope.nets {
				n, err := netip.ParsePrefix(cidr)
				if err != nil || !n.Addr().Is4() || !n.Addr().IsPrivate() || n.Masked() != n ||
					(n.Bits() != 8 && n.Bits() != 16 && n.Bits() != 24 && n.Bits() != 32) || addr == "0.0.0.0" ||
					(n.Bits() == 8 && n.Addr().As4()[0] != 10) {
					return "", fmt.Errorf("invalid friend LAN prefix")
				}
				fmt.Fprintf(&out, "#fl1p:%d:%s:%s\n", id, scope.mode, n)
				rows++
			}
		}
	}
	if rows > 4096 {
		return "", fmt.Errorf("too many friend LAN rules")
	}
	fmt.Fprintf(&out, "#fl1end:%d\n", rows)
	return out.String(), nil
}
