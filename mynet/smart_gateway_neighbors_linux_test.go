//go:build linux && !android

package mynet

import (
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

func TestSmartGatewayNeighborDrift(t *testing.T) {
	g := domain.DefaultGatewayIntent()
	g.DefaultPolicy = "local"
	g.Enabled = true
	c := sgContext{state: sgJournal{Revision: 1, Active: g}, now: 100}
	candidate := g
	candidate.Enabled = false
	initial := c.fingerprint(candidate)
	d := domain.GatewayDevice{DeviceID: "device", LANID: "br-office", Addresses: []string{"192.168.99.11"}, Evidence: "neighbor", ValidUntil: 150}
	c.devices = []domain.GatewayDevice{d}
	if c.fingerprint(candidate) != initial {
		t.Fatal("unverified neighbor changed trial")
	}
	c.devices[0].Conflict = true
	if c.fingerprint(candidate) == initial {
		t.Fatal("conflict ignored")
	}
	c.devices[0].Conflict = false
	c.devices[0].Verified = true
	if c.fingerprint(candidate) == initial {
		t.Fatal("new verified client ignored")
	}
	c.devices[0].Verified = false
	c.state.Active.Assignments = []domain.GatewayAssignment{{DeviceID: "device", PolicyRef: "inherit"}}
	if c.fingerprint(candidate) == initial {
		t.Fatal("active assignment ignored")
	}
	c.state.Active = g
	candidate.Assignments = []domain.GatewayAssignment{{DeviceID: "device", PolicyRef: "inherit"}}
	before := c.fingerprint(candidate)
	c.devices[0].BindingEpoch = "changed"
	if c.fingerprint(candidate) == before {
		t.Fatal("candidate binding ignored")
	}
}

func TestSmartGatewayNeighborRequests(t *testing.T) {
	g := domain.DefaultGatewayIntent()
	g.Enabled = true
	g.Policies = append(g.Policies, domain.GatewayAccessPolicy{ID: "fixed", Scope: "all_external", Exit: domain.GatewayExit{Mode: "fixed", NodeID: "2"}})
	g.Assignments = []domain.GatewayAssignment{{DeviceID: "device", PolicyRef: "fixed"}}
	d := domain.GatewayDevice{DeviceID: "device", LANID: "br-office", Addresses: []string{"192.168.99.11"}, Evidence: "dhcp", ValidUntil: 150}
	c := sgContext{state: sgJournal{Revision: 1, Active: g}, now: 100, devices: []domain.GatewayDevice{d}}
	if got := c.neighborRequests(); got != "neigh replace 192.168.99.11 dev br-office use\n" {
		t.Fatal(got)
	}
	for _, change := range []func(*domain.GatewayDevice){
		func(d *domain.GatewayDevice) { d.Verified = true },
		func(d *domain.GatewayDevice) { d.Conflict = true },
		func(d *domain.GatewayDevice) { d.ValidUntil = 100 },
		func(d *domain.GatewayDevice) { d.DeviceID = "unassigned" },
		func(d *domain.GatewayDevice) { d.LANID = "br0\nlink" },
		func(d *domain.GatewayDevice) { d.Addresses = []string{"203.0.113.55", "::1", "127.0.0.1"} },
		func(d *domain.GatewayDevice) { d.Evidence = "neighbor" },
	} {
		c.devices[0] = d
		change(&c.devices[0])
		if got := c.neighborRequests(); got != "" {
			t.Fatal("unsafe request", got)
		}
	}
	c.devices[0] = d
	c.state.Active.Enabled = false
	if c.neighborRequests() != "" {
		t.Fatal("disabled gateway")
	}
	c.state.Result = "reverted"
	c.state.RevertReason = "试用超时，已恢复原设置"
	if v := c.verification(); v.Status != "reverted" || !strings.Contains(v.Message, "超时") {
		t.Fatal(v)
	}
}
