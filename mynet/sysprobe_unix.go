//go:build !windows

package mynet

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
)

// gnbExeName 平台可执行名。
func gnbExeName() string { return "gnb" }

// gnbExtraDirs 非 Windows 的 gnb 常见安装位。
func gnbExtraDirs() []string {
	return []string{"/usr/bin", "/usr/local/bin", "/opt/mynet/bin"}
}

// pidAlive 存在性检查：signal 0 不发信号，只问「这个 pid 还在不在」。
func pidAlive(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Signal(syscall.Signal(0)) == nil
}

// Check all peers against one kernel snapshot. A default route never proves
// that a peer or an explicitly routed subnet is reachable.
type routeTable struct {
	prefixes map[netip.Prefix]bool
	text     strings.Builder
}

func (r *routeTable) add(p netip.Prefix, gateway netip.Addr, index int) {
	if !p.IsValid() {
		return
	}
	if r.prefixes == nil {
		r.prefixes = make(map[netip.Prefix]bool)
		r.text.WriteString("Destination        Gateway         IfIndex\n")
	}
	p = p.Masked()
	// Only an on-link route may cover a more specific destination.
	r.prefixes[p] = r.prefixes[p] || !gateway.IsValid() || gateway.IsUnspecified()
	if r.text.Len() < 8000 {
		via := "on-link"
		if gateway.IsValid() && !gateway.IsUnspecified() {
			via = gateway.String()
		}
		fmt.Fprintf(&r.text, "%-18s %-15s %d\n", p, via, index)
	}
}

func (r *routeTable) exists(dest string, cover bool) bool {
	p, err := netip.ParsePrefix(dest)
	if err != nil {
		addr, e := netip.ParseAddr(dest)
		if e != nil {
			return false
		}
		p = netip.PrefixFrom(addr, addr.BitLen())
	}
	if _, found := r.prefixes[p.Masked()]; found {
		return true
	}
	if cover {
		for bits := p.Bits() - 1; bits > 0; bits-- {
			if r.prefixes[netip.PrefixFrom(p.Addr(), bits).Masked()] {
				return true
			}
		}
	}
	return false
}

func statusRouteProbes() (func(string) bool, func(string) bool, func() string) {
	load := sync.OnceValue(readRouteTable)
	return func(s string) bool { return load().exists(s, false) }, func(s string) bool { return load().exists(s, true) }, func() string { return clipText(load().text.String(), 8000) }
}

func osRouteExists(s string) bool { return readRouteTable().exists(s, false) }

func localRouteExists(s string) bool { return readRouteTable().exists(s, true) }
