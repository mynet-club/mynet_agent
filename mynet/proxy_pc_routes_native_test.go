//go:build darwin || linux

package mynet

import (
	"testing"

	"github.com/mynet-club/mynet_agent/mynet/detector"
)

func TestNativeRouteSelection(t *testing.T) {
	view := pcRoutesFromRows([]detector.RouteEntry{
		{Destination: "0.0.0.0/0", Interface: "tun", Metric: 1},
		{Destination: "192.0.2.0/24", Interface: "tun", Metric: 30},
		{Destination: "192.0.2.0/24", Interface: "eth", Metric: 10},
		{Destination: "192.0.2.0/24", Interface: "tun", Metric: 10},
		{Destination: "192.0.2.1/32"},
	})
	if view["192.0.2.0/24"] != "eth" || view.routed("192.0.2.1", "eth") {
		t.Fatal(view)
	}
}

func TestNativeRoutingLive(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	view, err := readPCRoutes()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("prefixes=%d default=%t", len(view), view["0.0.0.0/0"] != "")
}
