package mynet

import (
	"errors"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

func testGatewayRoutingPlan() GatewayRoutingPlan {
	return GatewayRoutingPlan{
		TunDevice: "gnb0", Fwmark: 831,
		Authorized: map[string]bool{"101": true, "102": true},
		Routes: []GatewayRoute{
			{LAN: "br-lan", Source: "192.0.2.11", MAC: "02:00:00:00:00:11", Scope: "all_external", Exit: "101"},
			{LAN: "br-lan", Source: "192.0.2.12", MAC: "02:00:00:00:00:12", Scope: "only_list", Exit: "102", Targets: []string{"198.51.100.1", "203.0.113.0/24"}},
		},
		DNSPins: map[string]string{"192.0.2.21": "101", "192.0.2.22": "102"},
	}
}

func TestGatewayRoutingCompile(t *testing.T) {
	p := testGatewayRoutingPlan()
	b, pins, e := gatewayCompile(p)
	if e != nil || len(pins) != 4 || pins["192.0.2.11"] != "101" || pins["192.0.2.12"] != "102" || pins["192.0.2.21"] != "101" || pins["192.0.2.22"] != "102" {
		t.Fatal(pins, e)
	}
	for _, line := range []string{
		"type route hook output", "ip saddr 192.0.2.21 meta mark set 0x33f",
		"ip saddr 192.0.2.11 meta mark set 0x33f", "ip saddr 192.0.2.12 ip daddr @gw_c000020c",
		"ip daddr 198.51.100.1/32", "ip daddr 203.0.113.0/24",
		"meta nfproto ipv6 counter drop", "ct original ip saddr 192.0.2.11 ip saddr != 192.0.2.11",
		"oifname != \"gnb0\" counter drop",
	} {
		if !strings.Contains(b, line) {
			t.Error("missing", line)
		}
	}
	p.Routes[0].Deny = true
	p.Routes[1].Scope = "except_list"
	b, pins, e = gatewayCompile(p)
	if e != nil || pins["192.0.2.11"] != "" || !strings.Contains(b, "ip saddr 192.0.2.11 counter drop") || !strings.Contains(b, "ip daddr @gw_c000020c meta mark 0x33f meta mark set 0") {
		t.Fatal(e, b)
	}
	// Verify smart + fixed exit enforces TUN guard on marked traffic, and local blocks TUN.
	p2 := GatewayRoutingPlan{
		TunDevice: "gnb0", Fwmark: 831,
		Authorized: map[string]bool{"101": true},
		Routes: []GatewayRoute{
			{LAN: "br-lan", Source: "192.0.2.13", MAC: "02:00:00:00:00:13", Scope: "smart", Exit: "101"},
			{LAN: "br-lan", Source: "192.0.2.14", MAC: "02:00:00:00:00:14", Scope: "local"},
		},
	}
	b, pins, e = gatewayCompile(p2)
	if e != nil || pins["192.0.2.13"] != "101" || pins["192.0.2.14"] != "" {
		t.Fatal(pins, e)
	}
	if !strings.Contains(b, `ip saddr 192.0.2.13 meta mark 0x33f oifname != "gnb0" counter drop`) ||
		!strings.Contains(b, `ip saddr 192.0.2.14 oifname "gnb0" counter drop`) {
		t.Fatal(b)
	}
	// Empty plan resets table cleanly.
	b, pins, e = gatewayCompile(GatewayRoutingPlan{})
	if e != nil || len(pins) != 0 || !strings.Contains(b, "delete table inet mynet_gateway") {
		t.Fatal(b, pins, e)
	}
}

func TestGatewayRoutingInvalid(t *testing.T) {
	for _, bad := range []func(*GatewayRoutingPlan){
		func(p *GatewayRoutingPlan) { p.Routes[0].Source = p.Routes[1].Source },
		func(p *GatewayRoutingPlan) { p.Routes[0].MAC = "" },
		func(p *GatewayRoutingPlan) { p.Routes[0].Source = "127.0.0.1" },
		func(p *GatewayRoutingPlan) { p.Routes[0].LAN = "br;drop" },
		func(p *GatewayRoutingPlan) { p.Routes[0].Exit = "0" },
		func(p *GatewayRoutingPlan) { p.Routes[1].Targets = []string{"192.0.2.0/24\nflush ruleset"} },
		func(p *GatewayRoutingPlan) { p.DNSPins["192.0.2.11"] = "102" },
		func(p *GatewayRoutingPlan) { p.Fwmark = 0 },
	} {
		p := testGatewayRoutingPlan()
		bad(&p)
		if batch, pins, e := gatewayCompile(p); e == nil || pins != nil || batch != "" {
			t.Fatalf("unsafe plan: %+v", p)
		}
	}
	p := testGatewayRoutingPlan()
	delete(p.Authorized, "101")
	if _, _, e := gatewayCompile(p); !errors.Is(e, domain.ErrExitUnauthorized) {
		t.Fatal(e)
	}
}
