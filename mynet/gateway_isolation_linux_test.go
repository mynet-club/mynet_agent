//go:build linux && !android

package mynet

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

func TestSGIsolationIdentity(t *testing.T) {
	const mac = "02:00:00:00:00:11"
	const ip = "192.168.1.11"
	lans := gatewayLANPrefixes{"br0": {netip.MustParsePrefix("192.168.1.1/24")}}
	disabled, err := gatewayUCIStaticHosts(strings.NewReader("config host\n option mac "+mac+"\n option ip "+ip+"\n option disabled '1'\n"), lans)
	if err != nil || len(disabled) != 0 {
		t.Fatal("disabled host supplied lease", err)
	}
	o := domain.GatewayObservation{LAN: "br0", MAC: mac, IP: ip, Neighbor: "REACHABLE", LeaseUntil: 120}
	build := func(obs ...domain.GatewayObservation) []domain.GatewayDevice {
		t.Helper()
		ds, err := gatewayUniqueSources("lab", 100, obs)
		if err != nil || len(ds) != len(obs) {
			t.Fatal(err, len(ds))
		}
		return ds
	}
	old := build(o)[0]
	if !old.Verified || old.ValidUntil != 120 {
		t.Fatal("lease")
	}
	changed := o
	changed.MAC = "02:00:00:00:00:12"
	if build(changed)[0].DeviceID == old.DeviceID {
		t.Fatal("lease transfer retained identity")
	}
	for _, lan := range []string{"br0", "guest"} {
		changed.LAN = lan
		for _, d := range build(o, changed) {
			if d.Verified || !d.Conflict {
				t.Fatal("ambiguous source", lan)
			}
		}
	}
	o.LeaseUntil = 100
	if build(o)[0].Verified {
		t.Fatal("expired lease")
	}
	o.LeaseUntil = 160
	fresh := build(o)[0]
	if fresh.DeviceID != old.DeviceID || fresh.BindingEpoch == old.BindingEpoch {
		t.Fatal("renewal")
	}
}

func TestSGIsolationRouting(t *testing.T) {
	p := testGatewayRoutingPlan()
	p.Routes[0].Scope = "smart"
	p.SmartPrefixes = []string{"203.0.113.0/24"}
	other := p.Routes[0]
	other.Source = "192.0.2.13"
	p.Routes = append(p.Routes, other)
	rules, pins, err := gatewayCompile(p)
	if err != nil || pins[other.Source] != "101" {
		t.Fatal(err)
	}
	for _, want := range []string{
		`ether saddr 02:00:00:00:00:11 ip saddr != { 192.0.2.11, 192.0.2.13 } counter drop`,
		`ip saddr 192.0.2.11 ip daddr @region oifname != "gnb0" counter drop`,
		`ether saddr 02:00:00:00:00:11 meta nfproto ipv6 counter drop`,
		`dns_identity iifname != "br-lan" ip saddr 192.0.2.11`,
		`guard ip saddr 192.0.2.21 counter drop`,
	} {
		if !strings.Contains(rules, want) {
			t.Error("missing", want)
		}
	}
	p.Routes[1].Exit = ""
	p.Routes[1].MAC = ""
	if _, _, err = gatewayCompile(p); err == nil {
		t.Fatal("strict list without identity")
	}
}

func TestSGIsolationExitAndReturn(t *testing.T) {
	g := domain.DefaultGatewayIntent()
	g.Enabled = true
	c := sgContext{scope: "lab", now: 100, auth: map[string]bool{"101": true, "102": true}}
	c.state.Active = domain.DefaultGatewayIntent()
	for i, id := range []string{"101", "102"} {
		r := testGatewayRoutingPlan().Routes[i]
		c.devices = append(c.devices, domain.GatewayDevice{DeviceID: id, LANID: r.LAN, MAC: r.MAC, Addresses: []string{r.Source}, Verified: true, BindingEpoch: "epoch", ValidUntil: 150})
		g.Assignments = append(g.Assignments, domain.GatewayAssignment{DeviceID: id, PolicyRef: id})
		g.Policies = append(g.Policies, domain.GatewayAccessPolicy{ID: id, Scope: "all_external", Exit: domain.GatewayExit{Mode: "fixed", NodeID: id}})
	}
	compile := func() (GatewayRoutingPlan, SmartDNSPlan) {
		t.Helper()
		rp, dp, e := c.compileSources(g, GatewayRoutingPlan{TunDevice: "gnb0", Fwmark: 831, Authorized: c.auth, DNSPins: map[string]string{}}, SmartDNSPlan{Trial: "t", Generation: 1, Listen: "0.0.0.0:15353", ProtectedListen: "0.0.0.0:15354", AllowLocal: true, Sources: map[string]SmartDNSSource{}})
		if e != nil {
			t.Fatal(e)
		}
		return rp, dp
	}
	c.auth["101"] = false
	rp, dp := compile()
	if !rp.Routes[0].Deny || rp.Routes[0].Exit != "" || !dp.Sources["192.0.2.11"].Deny || rp.Routes[1].Exit != "102" || len(rp.DNSPins) != 1 {
		t.Fatal("revocation drift")
	}
	c.auth["101"] = true
	rp, dp = compile()
	if rp.Routes[0].Exit != "101" || len(rp.DNSPins) != 2 {
		t.Fatal("restore")
	}
	plan := func() {
		c.state.Trial = &sgTrial{ID: "t", Phase: "pending", Candidate: g, Deadline: 140, Plan: c.fingerprint(g)}
	}
	plan()
	var b strings.Builder
	c.observeRules(&b, dp)
	raw := ""
	for _, d := range c.devices {
		name := sgSet("t", netip.MustParseAddr(d.Addresses[0]))
		if !strings.Contains(b.String(), "ct state new") || !strings.Contains(b.String(), "ip daddr @ans_"+name+" add @"+name) || !strings.Contains(b.String(), "th dport . th sport @"+name+" counter") {
			t.Fatal("missing tuple guard")
		}
		raw += "ct direction reply ct state established ip saddr . meta l4proto . th dport . th sport @" + name + " counter packets 1 bytes 80\n"
	}
	check := func() sgVerification { return c.checkEvidence(dp, func(...string) (string, error) { return raw, nil }) }
	if v := check(); v.Status != "verified" || !strings.Contains(v.Message, "实际出口身份未核实") {
		t.Fatal(v)
	}
	good := raw
	for _, bad := range []string{"bytes 0", "bytes invalid", "bytes 80 drop"} {
		raw = strings.Replace(good, "bytes 80", bad, 1)
		if v := check(); v.Status != "waiting" {
			t.Fatal("invalid counter accepted", v)
		}
	}
	raw = good
	c.devices[0].BindingEpoch = "changed"
	plan()
	if v := check(); v.Status != "failed" {
		t.Fatal("stale view", v)
	}
	c.devices = c.devices[1:]
	plan()
	if v := check(); v.Status != "waiting" {
		t.Fatal("missing assignment", v)
	}
}
