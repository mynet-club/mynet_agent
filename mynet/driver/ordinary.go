package driver

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

// The server owns the partition. Intersect its positive list with the exact
// native host map so an unaddressed peer cannot invalidate the whole file.
func renderOrdinary(g *domain.GnbIntent) (string, error) {
	if g.Discovery == nil || g.Discovery.Ordinary == nil {
		return "", nil
	}
	d := g.Discovery.Ordinary
	if len(d.Peers) == 0 {
		return "", nil
	}
	if g.Options == nil || !g.Options.SafeIndex || len(g.Discovery.IndexServers) != 0 {
		return "", fmt.Errorf("ordinary discovery requires a signed index")
	}
	blocked := map[string]bool{g.Identity.NodeID: true}
	signed := map[string]bool{}
	for _, s := range g.Discovery.StaticNodes {
		if strings.Contains(s.Role, "i") {
			blocked[s.NodeID] = true
			signed[s.Endpoint] = true
		}
	}
	if len(signed) == 0 {
		return "", fmt.Errorf("missing signed index")
	}
	hosts := map[string]bool{}
	for _, line := range strings.Split(RenderGNBRouteConf(g), "\n") {
		fields := strings.Split(line, "|")
		if len(fields) == 3 && fields[2] == "255.255.255.255" && isRouteConfHostIP(fields[1]) {
			hosts[fields[0]] = true
		}
	}
	peers := []string{}
	for _, id := range d.Peers {
		n, err := strconv.ParseUint(id, 10, 64)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != id || blocked[id] {
			return "", fmt.Errorf("invalid ordinary peer")
		}
		blocked[id] = true
		if hosts[id] {
			peers = append(peers, id)
		}
	}
	if len(peers) == 0 {
		return "", nil
	}
	if len(peers) > 128 || len(d.Servers) == 0 || len(d.Servers) > 8 {
		return "", fmt.Errorf("ordinary discovery outside native limits")
	}
	seen := map[string]bool{}
	var b strings.Builder
	for _, ep := range d.Servers {
		addr, err := netip.ParseAddrPort(ep)
		if err != nil || !addr.Addr().Is4() || !addr.Addr().IsGlobalUnicast() || addr.Port() == 0 || seen[addr.String()] || (signed[addr.String()] && !d.SharedEndpoint) {
			return "", fmt.Errorf("invalid ordinary index")
		}
		seen[addr.String()] = true
		fmt.Fprintf(&b, "index %s %d\n", addr.Addr(), addr.Port())
	}
	sort.Strings(peers)
	for _, id := range peers {
		fmt.Fprintf(&b, "peer %s\n", id)
	}
	return b.String(), nil
}
