package mynet

import (
	"fmt"
	"github.com/mynet-club/mynet_agent/mynet/utc/endpoint"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUTCTransport(t *testing.T) {
	st := NodeStatus{NodeID: "100", Peers: []PeerRow{
		{LocalNodeID: "100", NodeID: "200", ConnectionStatus: "relay"},
		{LocalNodeID: "100", NodeID: "201", ConnectionStatus: "direct"},
		{LocalNodeID: "101", NodeID: "200", ConnectionStatus: "direct"},
	}}
	pair := endpoint.PairView{LocalID: 100, PeerID: 200, Mode: 2, State: endpoint.PairStateTCP, BridgeUp: true, LeaseValid: true, ExpiresAt: 500}
	markUTCTransport(&st, []endpoint.PairView{pair}, 499)
	if st.Peers[0].Transport != "utc_tcp" || st.Peers[0].ConnectionStatus != "relay" || st.Peers[1].Transport != "" || st.Peers[2].Transport != "" {
		t.Fatal(st.Peers)
	}
	markUTCTransport(&st, []endpoint.PairView{pair}, 500)
	if st.Peers[0].Transport != "" {
		t.Fatal("expired pair retained")
	}
	for _, change := range []func(*endpoint.PairView){
		func(p *endpoint.PairView) { p.LocalID = 101 }, func(p *endpoint.PairView) { p.LeaseValid = false },
		func(p *endpoint.PairView) { p.BridgeUp = false }, func(p *endpoint.PairView) { p.State = "revoking" },
		func(p *endpoint.PairView) { p.Mode = 1 },
	} {
		v := pair
		change(&v)
		markUTCTransport(&st, []endpoint.PairView{v}, 499)
		if st.Peers[0].Transport != "" {
			t.Fatalf("invalid view marked TCP: %+v", v)
		}
	}
}

func TestUTCTransportFromProjection(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	t.Setenv("MYNET_UTC_CONFIG", filepath.Join(home, "missing.conf"))
	dir := filepath.Join(home, "conf", "online", "1000")
	pair := filepath.Join(home, "state", "utc", "utcd", "pairs", "3000-b")
	for _, path := range []string{dir, pair} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, body string) {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(home, "conf", "mode.json"), `{"mode":"online","active":{"node_id":"1000"}}`)
	write(filepath.Join(dir, "node.conf"), "")
	now := time.Now().Unix()
	end := now + 3600
	manifest := strings.Repeat("1", 64)
	write(filepath.Join(dir, "utc.conf"), fmt.Sprintf("utc-v2 mynet-prod nodeTest 1000 7 00112233445566778899aabbccddeeff 12345 3\npeer 2000 3000 5 2 1 1 %d 4 00000000000000000000ffff7f000001 19710 0 %s\n", end, manifest))
	for _, file := range []string{"lease-a-to-b.json", "lease-b-to-a.json"} {
		write(filepath.Join(pair, file), fmt.Sprintf(`{"pair_id":3000,"pair_gen":5,"expires_at":%d,"manifest":"%s"}`, end, manifest))
	}
	write(filepath.Join(pair, "bridge.status"), fmt.Sprintf("bridge_up=1\npair_id=3000\npair_gen=5\nexpires_at=%d\nupdated_at=%d\npid=%d\n", end, now, os.Getpid()))
	st := NodeStatus{Home: home, NodeID: "1000", Peers: []PeerRow{{NodeID: "2000", LocalNodeID: "1000", ConnectionStatus: "direct"}}}
	attachUTCTransport(&st)
	if st.Peers[0].Transport != "utc_tcp" {
		t.Fatal("missing UTC transport")
	}
}
