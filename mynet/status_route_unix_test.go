//go:build !windows

package mynet

import (
	"net/netip"
	"testing"
)

func TestRouteSnapshotCoverage(t *testing.T) {
	r := new(routeTable)
	via := netip.MustParseAddr("192.0.2.1")
	r.add(netip.MustParsePrefix("0.0.0.0/0"), via, 2)
	r.add(netip.MustParsePrefix("10.0.0.0/8"), via, 2)
	r.add(netip.MustParsePrefix("192.0.2.0/24"), netip.Addr{}, 3)
	if r.exists("203.0.113.5", true) || r.exists("10.1.2.3", true) || r.exists("192.0.2.4", false) || !r.exists("192.0.2.4", true) || !r.exists("10.0.0.0/8", false) {
		t.Fatal("default or gateway route confused with direct coverage")
	}
}
