package mynet

import (
	"github.com/mynet-club/mynet_agent/mynet/driver"
	"testing"
)

func TestNodeStatusDualModelFieldsAndLifecycle(t *testing.T) {
	f := newFixture(t)
	f.write("conf/mynet.conf", "NODE_ID=1001\n")
	f.write("var/gnb/node.conf", "nodeid 1001\n")
	f.write("var/gnb/gnb.pid", "4242\n")
	f.write("var/bundle.json", `{"network":{
		"addresses":["10.0.0.1/32"],
		"routes":[
			{"prefix":"10.0.0.2/32","dev":"gnb_tun"},
			{"prefix":"10.0.0.3/32","dev":"gnb_tun"},
			{"prefix":"10.0.0.4/32","dev":"gnb_tun"}
		]
	},"gnb":{"nodes":[
		{"node_id":"1001","tun_address":"10.0.0.1/32"},
		{"node_id":"1002","tun_address":"10.0.0.2/32"},
		{"node_id":"1003","tun_address":"10.0.0.3/32"},
		{"node_id":"1004","tun_address":"10.0.0.4/32"}
	]}}`)
	confirmed := int64(1799999900)
	p := f.probe()
	p.gnbPath = "/usr/bin/gnb"
	p.pidAlive = func(int) bool { return true }
	p.findIface = func(string) string { return "utun4" }
	p.routeExists = func(string) bool { return true }
	p.gnbPeerLinks = func(string) map[int64]PeerLinkInfo {
		return map[int64]PeerLinkInfo{
			1001: {Link: "local", ConnectionStatus: "local", Overlay: "10.0.0.1"},
			1002: {Link: "direct", ConnectionStatus: "direct", Overlay: "10.0.0.2", LatencyMs: 51, LastConfirmedAt: &confirmed},
			1003: {Link: "relay", ConnectionStatus: "relay", Overlay: "10.0.0.3", LatencyMs: 88, LastConfirmedAt: &confirmed},
			1004: {Link: "direct", ConnectionStatus: "direct", Overlay: "10.0.0.4", LatencyMs: 0, LastConfirmedAt: &confirmed},
		}
	}
	st := computeNodeStatus(p)
	if st.Driver != "gnb" {
		t.Fatalf("driver=%q want gnb", st.Driver)
	}
	if st.ObservedAt <= 0 || st.LinkFreshnessSec != 75 {
		t.Fatalf("observed_at=%d freshness=%d want >0 and 75", st.ObservedAt, st.LinkFreshnessSec)
	}
	if len(st.Peers) != 4 {
		t.Fatalf("peers=%d want 4", len(st.Peers))
	}
	// direct with latency
	if st.Peers[1].LocalNodeID != "1001" || st.Peers[1].ConnectionStatus != "direct" || st.Peers[1].LatencyMs != 51 || st.Peers[1].LastConfirmedAt == nil || *st.Peers[1].LastConfirmedAt != confirmed {
		t.Fatalf("direct peer mismatch: %+v", st.Peers[1])
	}
	// relay must clear stale latency
	if st.Peers[2].ConnectionStatus != "relay" || st.Peers[2].LatencyMs != 0 || st.Peers[2].LastConfirmedAt == nil {
		t.Fatalf("relay peer mismatch: %+v", st.Peers[2])
	}
	// direct with zero/missing latency remains direct
	if st.Peers[3].ConnectionStatus != "direct" || st.Peers[3].LatencyMs != 0 {
		t.Fatalf("zero-latency direct peer mismatch: %+v", st.Peers[3])
	}
	links := p.gnbPeerLinks("")
	links[9999] = links[1002]
	delete(links, 1002)
	p.gnbPeerLinks = func(string) map[int64]PeerLinkInfo { return links }
	if got := computeNodeStatus(p).Peers[1]; got.ConnectionStatus != "unknown" || got.LatencyMs != 0 || got.LastConfirmedAt != nil {
		t.Fatalf("reused overlay inherited another node's link: %+v", got)
	}
	links[1002] = links[9999]
	delete(links, 9999)
	// when local GNB stops, connection_status must become disconnected and clear confirmation/latency
	p.pidAlive = func(int) bool { return false }
	stopped := computeNodeStatus(p)
	if stopped.Peers[1].ConnectionStatus != "disconnected" || stopped.Peers[1].Link != "offline" || stopped.Peers[1].LatencyMs != 0 || stopped.Peers[1].LastConfirmedAt != nil {
		t.Fatalf("stopped peer mismatch: %+v", stopped.Peers[1])
	}
}

func TestNodeStatusActivityIsolation(t *testing.T) {
	links := map[int64]driver.PeerLink{1: {Link: "local"}, 2: {Link: "direct", PeerIn: 20, PeerOut: 31}, 3: {Link: "offline"}, 4: {Link: "relay"}}
	a := activityForObserver("1", 10, links)
	if len(a.Counters) != 2 || a.Counters["2"] != [2]uint64{20, 31} || activityForObserver("2", 10, links).Counters != nil {
		t.Fatal(a)
	}
}
