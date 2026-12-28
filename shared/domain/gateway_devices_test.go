package domain

import "testing"

func TestGatewayDeviceInheritance(t *testing.T) {
	g := []GatewayGroup{{"shop", "店铺", "a"}, {"guest", "访客", "inherit"}}
	a := []GatewayAssignment{{"d1", "shop", "inherit", ""}, {"d2", "shop", "b", "客服"}}
	refs := map[string]bool{"a": true, "b": true, "local": true}
	assert := func(id, ref, source string) {
		t.Helper()
		if err := ValidateGatewayGroups(g, a, refs); err != nil {
			t.Fatal(err)
		}
		if p, s := ResolveGatewayPolicy(id, "local", g, a); p != ref || s != source {
			t.Fatalf("%s got %s %s", id, p, s)
		}
	}
	assert("d1", "a", "group")
	assert("d2", "b", "device")
	assert("new", "local", "default")
	// Empty group is allowed; moving a member into an inherit-only group falls back to default.
	g = append(g, GatewayGroup{"empty", "空组", "a"})
	a[0].GroupID = "guest"
	assert("d1", "local", "default")
	// Deleting an empty group succeeds; deleting a referenced group fails.
	g = g[:2]
	g = g[1:]
	if ValidateGatewayGroups(g, a, refs) == nil {
		t.Fatal("dangling group accepted")
	}
	a[1].GroupID = ""
	assert("d2", "b", "device")
	// Removing a member's explicit override after leaving group falls back to default.
	a[1].PolicyRef = "inherit"
	assert("d2", "local", "default")
	a[1].PolicyRef = "b"
	if ValidateGatewayGroups(g, append(a, a[1]), refs) == nil {
		t.Fatal("duplicate assignment")
	}
	if ValidateGatewayGroups(append(g, GatewayGroup{"g2", "访客", "b"}), a, refs) == nil {
		t.Fatal("duplicate name")
	}
	a[1].PolicyRef = "missing"
	if ValidateGatewayGroups(g, a, refs) == nil {
		t.Fatal("missing policy")
	}
	// Defensive: empty PolicyRef in ResolveGatewayPolicy never returns empty ref.
	if p, s := ResolveGatewayPolicy("d2", "local", g, []GatewayAssignment{{DeviceID: "d2", GroupID: "guest", PolicyRef: ""}}); p != "local" || s != "default" {
		t.Fatalf("empty policy ref got %s %s", p, s)
	}
}

func TestGatewayDeviceIdentity(t *testing.T) {
	lease := GatewayObservation{LAN: "lan", IP: "192.168.1.5", MAC: "02:00:00:00:00:01", LeaseUntil: 130, Hostname: "alice"}
	neighbor := GatewayObservation{LAN: lease.LAN, IP: lease.IP, MAC: lease.MAC, Neighbor: "REACHABLE"}
	build := func(now int64, obs ...GatewayObservation) []GatewayDevice {
		t.Helper()
		d, e := BuildGatewayDevices("tenant1", now, obs)
		if e != nil {
			t.Fatal(e)
		}
		return d
	}
	d := build(100, lease, neighbor)[0]
	if !d.Verified || d.ValidUntil != 130 || d.Alias != "alice" {
		t.Fatal(d)
	}
	if build(101, neighbor, lease)[0].BindingEpoch != d.BindingEpoch {
		t.Fatal("unstable epoch")
	}
	if build(130, lease, neighbor)[0].Verified {
		t.Fatal("expired lease")
	}
	if build(100, lease)[0].Verified {
		t.Fatal("lease without neighbour")
	}
	if build(100, neighbor)[0].Verified {
		t.Fatal("neighbour without lease")
	}
	for _, st := range []string{"STALE", "DELAY"} {
		neighbor.Neighbor = st
		got := build(100, lease, neighbor)[0]
		if !got.Verified || got.Evidence != "dhcp+neighbor" || got.BindingEpoch != d.BindingEpoch || got.ValidUntil != 130 {
			t.Fatalf("dynamic state %s should stay verified with stable epoch: %+v", st, got)
		}
		if build(100, neighbor)[0].Verified {
			t.Fatalf("state %s without lease must not verify", st)
		}
	}
	neighbor.Neighbor = "PROBE"
	if build(100, lease, neighbor)[0].Verified {
		t.Fatal("probe neighbour must not verify")
	}
	neighbor.Neighbor = "PERMANENT"
	neighbor.IP = "192.168.1.6"
	changed := build(101, neighbor)[0]
	if !changed.Verified || changed.DeviceID != d.DeviceID || changed.BindingEpoch == d.BindingEpoch {
		t.Fatal(changed)
	}
	neighbor.MAC = "02:00:00:00:00:02"
	neighbor.IP = lease.IP
	conflicts := build(101, neighbor, lease)
	if len(conflicts) != 2 || conflicts[0].Verified || conflicts[1].Verified || !conflicts[0].Conflict || !conflicts[1].Conflict {
		t.Fatal(conflicts)
	}
	neighbor.LAN = "guest"
	if build(101, neighbor)[0].DeviceID == d.DeviceID {
		t.Fatal("reuse across LAN")
	}
}
