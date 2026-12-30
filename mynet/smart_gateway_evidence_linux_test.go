//go:build linux && !android

package mynet

import (
	"github.com/mynet-club/mynet_agent/shared/domain"
	"net/netip"
	"strings"
	"testing"
)

func TestSmartGatewayEvidence(t *testing.T) {
	a, b := "192.168.7.11", "192.168.7.12"
	device := func(id, addr string) domain.GatewayDevice {
		return domain.GatewayDevice{DeviceID: id, LANID: "br0", MAC: "02:00:00:00:00:01", Verified: true, ValidUntil: 300, Addresses: []string{addr}}
	}
	c := sgContext{now: 100, state: sgJournal{Version: 1, Revision: 3, Active: domain.DefaultGatewayIntent()}, devices: []domain.GatewayDevice{device("a", a), device("b", b)}}
	g := domain.DefaultGatewayIntent()
	g.Enabled = true
	g.Assignments = []domain.GatewayAssignment{{DeviceID: "a", PolicyRef: "deny"}, {DeviceID: "b", PolicyRef: "smart"}}
	p := SmartDNSPlan{Trial: "new", Sources: map[string]SmartDNSSource{a: {Deny: true}, b: {Scope: "smart"}}}
	plan := func() {
		c.state.Trial = &sgTrial{ID: "new", Phase: "pending", Deadline: 160, Candidate: g, Plan: c.fingerprint(g)}
	}
	plan()
	var raw, guard string
	calls := 0
	list := func(args ...string) (string, error) {
		calls++
		if args[3] == "guard" {
			return guard, nil
		}
		if args[3] == "evidence" {
			return raw, nil
		}
		return "", nil
	}
	expect := func(status string) {
		t.Helper()
		v := c.checkEvidence(p, list)
		if v.Status != status {
			t.Fatalf("want %s, got %+v", status, v)
		}
	}
	reply := func(id, ip, prefix string) string {
		return "ct direction reply ct state established ip saddr @" + prefix + sgSet(id, netip.MustParseAddr(ip)) + " counter packets 1 bytes 99"
	}
	drop := `iifname "br0" ip saddr 192.168.7.11 counter packets 1 bytes 84 drop`
	expect("waiting")
	raw = reply("new", b, "")
	for _, bad := range []string{"", strings.Replace(drop, "packets 1", "packets 0", 1), strings.Replace(drop, "br0", "br1", 1), strings.Replace(drop, a, b, 1), strings.Replace(drop, "counter", "ether saddr != 02:00:00:00:00:01 counter", 1), strings.Replace(drop, "drop", "accept", 1)} {
		guard = bad
		expect("waiting")
	}
	guard = drop
	raw = reply("old", b, "")
	expect("waiting")
	raw = reply("new", b, "")
	expect("verified")
	c.now = 160
	expect("failed")
	c.now = 100
	c.state.Trial.Phase = "recovering"
	expect("failed")
	var rules strings.Builder
	c.observeRules(&rules, p)
	if rules.Len() != 0 {
		t.Fatal("recovery published trial counters")
	}
	c.state.Trial = nil
	expect("failed")
	g.Assignments = g.Assignments[:1]
	plan()
	raw = ""
	expect("verified")
	p.Trial = "old"
	expect("failed")
	p.Trial = "new"
	c.devices[0].ValidUntil = 99
	expect("waiting")
	c.devices[0].ValidUntil = 300
	c.state.Active = g
	g.Enabled = false
	plan()
	p.Sources[a] = SmartDNSSource{Scope: "local"}
	ids, scope, _ := c.impact(g)
	if len(ids) != 1 || ids[0] != "a" || scope != "device" {
		t.Fatal(ids, scope)
	}
	c.observeRules(&rules, p)
	if !strings.Contains(rules.String(), "ct state new") || !strings.Contains(rules.String(), "@flow_") || strings.Contains(rules.String(), b) {
		t.Fatal(rules.String())
	}
	expect("waiting")
	raw = reply("new", a, "")
	expect("waiting")
	raw = reply("new", a, "flow_")
	expect("verified")
	c.state.Active = g
	g.Enabled = true
	p.Sources[a] = SmartDNSSource{Deny: true}
	plan()
	guard = ""
	expect("waiting")
	guard = drop
	expect("verified")
	c.state.Active = g
	g.Assignments = append([]domain.GatewayAssignment(nil), g.Assignments...)
	g.Assignments[0].Alias = "new name"
	g.Groups = []domain.GatewayGroup{{GroupID: "empty", Name: "empty", PolicyRef: "smart"}}
	plan()
	calls = 0
	expect("verified")
	if calls != 0 {
		t.Fatal("metadata used traffic")
	}
	g.DNS.Mode = "managed"
	plan()
	raw = ""
	expect("waiting")
	local := domain.DefaultGatewayIntent()
	c.state.Active = local
	c.state.Active.Enabled = true
	g = local
	plan()
	if len(c.targets(g)) != 2 {
		t.Fatal("local-only disable lacks targets")
	}
	raw = ""
	expect("waiting")
	c.devices = nil
	plan()
	expect("waiting")
}

func TestSmartGatewayToggleWithUpstreamNeighbors(t *testing.T) {
	g := domain.DefaultGatewayIntent()
	c := sgContext{now: 10, devices: []domain.GatewayDevice{
		{DeviceID: "client", Verified: true, ValidUntil: 20},
		{DeviceID: "router", Evidence: "neighbor"},
	}}
	c.base.Client = true
	c.state.Active = g
	c.state.Active.Enabled = true
	for _, candidate := range []domain.GatewayIntent{g, c.state.Active} {
		ids, scope, _ := c.impact(candidate)
		if scope != "network" || len(ids) != 1 || ids[0] != "client" {
			t.Fatal(ids, scope)
		}
		c.state.Active = candidate
	}
	g.Assignments = []domain.GatewayAssignment{{DeviceID: "router", PolicyRef: "deny"}}
	if len(c.targets(g)) != 2 {
		t.Fatal("explicit unverified binding must still block verification")
	}
}
