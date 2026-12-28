package domain

import "testing"

func TestRuntimeExitsPreservesGatewayPlan(t *testing.T) {
	src := []ProxyExit{{NodeID: "2", Enabled: true, Order: 1}, {NodeID: "3", Enabled: true, Weight: 30}, {NodeID: "1", Enabled: true, Weight: 70}, {NodeID: "4"}}
	gw := RuntimeExits(src, false)
	pc := RuntimeExits(src, true)
	if len(gw) != 3 || gw[0].NodeID != "1" || gw[1].Order != 0 || gw[2].Order != 1 || pc[1].Order != 2 || src[1].Order != 0 {
		t.Fatal(src, gw, pc)
	}
	for _, bad := range [][]ProxyExit{{src[0], src[0]}, {{NodeID: "1", Weight: 101}}, {{NodeID: "1", Order: -1}}} {
		if (&ProxyPolicy{Exits: bad}).Validate() == nil {
			t.Fatal(bad)
		}
	}
}
