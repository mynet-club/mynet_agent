//go:build linux && !android

package mynet

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"time"
)

// A lease alone must never open a route. Ask the kernel to resolve only
// explicitly assigned LAN clients before compiling the first set of rules.
// NTF_USE requests normal ARP resolution; no MAC or static entry is supplied.
func (c *sgContext) neighborRequests() string {
	g := c.state.Active
	if !g.Enabled || c.state.Revision == 0 {
		return ""
	}
	assigned := make(map[string]bool, len(g.Assignments))
	for _, a := range g.Assignments {
		assigned[a.DeviceID] = true
	}
	var b strings.Builder
	n := 0
	for _, d := range c.devices {
		if !assigned[d.DeviceID] || d.Verified || d.Conflict || d.ValidUntil <= c.now || d.Evidence != "dhcp" || !gatewayDeviceName.MatchString(d.LANID) {
			continue
		}
		policy := sgPolicy(g, d.DeviceID)
		if policy.Scope == "deny" || !sgStrictSource(policy) {
			continue
		}
		for _, raw := range d.Addresses {
			addr, err := netip.ParseAddr(raw)
			if err != nil || !addr.Is4() || !addr.IsPrivate() {
				continue
			}
			fmt.Fprintf(&b, "neigh replace %s dev %s use\n", addr, d.LANID)
			n++
			if n == 256 {
				return b.String()
			}
		}
	}
	return b.String()
}

func (c *sgContext) resolveAssignedNeighbors(ctx context.Context) error {
	batch := c.neighborRequests()
	if batch == "" {
		return nil
	}
	step, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(step, resolveBin("ip"), "-4", "-force", "-batch", "-")
	cmd.Stdin = strings.NewReader(batch)
	if err := cmd.Run(); err != nil {
		// Keep the original fail-closed snapshot on systems without NTF_USE.
		return nil
	}
	// One bounded observation window for the whole batch. Never send client
	// traffic or infer ownership from a successful command.
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(200 * time.Millisecond):
	}
	devices, err := DiscoverGatewayDevices(ctx, c.scope, c.lans)
	if err != nil {
		return err
	}
	c.devices = devices
	c.now = time.Now().Unix()
	return nil
}
