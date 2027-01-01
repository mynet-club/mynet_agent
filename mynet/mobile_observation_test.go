package mynet

import (
	"github.com/mynet-club/mynet_agent/mynet/driver/gnbmap"
	"net/netip"
	"testing"
)

func TestMobileIndexObservation(t *testing.T) {
	s := gnbmap.Snapshot{LocalID: 42, KeepAlive: 100, LocalEndpoint4: netip.MustParseAddr("8.8.4.4"), Nodes: []gnbmap.Node{{ID: 42, Received4: 95}}}
	if indexObservation(s, "42", 101) != "8.8.4.4" || indexObservation(s, "43", 101) != "" || indexObservation(s, "42", 109) != "" {
		t.Fatal("session mismatch")
	}
	s.LocalEndpoint4 = netip.MustParseAddr("172.26.3.227")
	if indexObservation(s, "42", 101) != "" {
		t.Fatal("private hop")
	}
	s.LocalEndpoint4 = netip.MustParseAddr("8.8.4.4")
	s.Nodes[0].Received4 = 1
	if indexObservation(s, "42", 101) != "" {
		t.Fatal("expired echo")
	}
}
