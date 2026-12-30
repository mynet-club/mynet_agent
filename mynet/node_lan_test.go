package mynet

import (
	"fmt"
	"net"
	"strings"
	"testing"
)

func TestReadLANStatusEvidence(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) == 0 {
		t.Fatal("need one local interface")
	}
	row := fmt.Sprintf("200 3232235778 9016 %d 99\n", ifaces[0].Index)
	header := "lan2 42 100 100\n"
	for _, tc := range []struct {
		name, input, transport, status string
		enabled, want                  bool
	}{
		{"verified while relayed", header + row, "", "relay", true, true},
		{"verified while direct", header + row, "", "direct", true, true},
		{"old driver", "lan1 42 100 100\n" + row, "", "direct", true, false},
		{"wrong PID", "lan2 43 100 100\n" + row, "", "direct", true, false},
		{"wrong observer", "lan2 42 101 100\n" + row, "", "direct", true, false},
		{"disabled", header + row, "", "direct", false, false},
		{"invalid address", header + strings.Replace(row, "3232235778", "134744072", 1), "", "direct", true, false},
		{"future", header + strings.Replace(row, " 99", " 101", 1), "", "direct", true, false},
		{"expired", header + strings.Replace(row, " 99", " 93", 1), "", "direct", true, false},
		{"unknown", header + row, "", "unknown", true, false},
		{"managed", header + row, "utc_tcp", "direct", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NodeStatus{NodeID: "100", ProcessPID: 42, Peers: []PeerRow{{LocalNodeID: "100", NodeID: "200", ConnectionStatus: tc.status, Link: tc.status, Transport: tc.transport, LatencyMs: 30}}}
			readLANStatus(&s, strings.NewReader(tc.input), 100, tc.enabled)
			p := s.Peers[0]
			if (p.LANVerifiedAt != 0) != tc.want || (tc.want && p.LANEndpoint != "192.168.1.2:9016") {
				t.Fatalf("wrong LAN evidence %+v", p)
			}
			if p.Transport != tc.transport || p.ConnectionStatus != tc.status || p.Link != tc.status || p.LatencyMs != 30 || p.LastConfirmedAt != nil {
				t.Fatalf("changed native status %+v", p)
			}
		})
	}
}
