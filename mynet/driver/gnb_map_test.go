package driver

import (
	"fmt"
	"github.com/mynet-club/mynet_agent/mynet/driver/gnbmap"
	"net/netip"
	"testing"
	"time"
)

func TestMapPeerMatchesCtl(t *testing.T) {
	now := time.Now().Unix()
	for _, tc := range []struct {
		flags         uint32
		v4, v6, relay int64
	}{
		{4, now, 0, 0}, {12, now, now, 0}, {8, 0, now, 0}, {4, now - 100, 0, 0}, {4, now - 15, 0, now}, {0, 0, 0, now}, {4, now + 60, 0, 0},
	} {
		n := gnbmap.Node{ID: 2, Flags: tc.flags | 0x6700, In: 121, Out: 333, LatencyUS: 1500, Received4: tc.v4, Received6: tc.v6, RelayReceived: tc.relay, IPv4: netip.MustParseAddr("10.0.0.2")}
		text := fmt.Sprintf("node 2\ntun_ipv4 10.0.0.2\nin 121\nout 333\naddr4_ping_latency_usec:1500\naddr4_update_ts_sec:%d\naddr6_update_ts_sec:%d\nrelay_rx_ts_sec:%d\nproxy_stale:1\nproxy_ingress:closed\nproxy_recovering:1\n", tc.v4, tc.v6, tc.relay)
		if tc.flags&4 != 0 {
			text += "ipv4 Direct Point to Point\n"
		}
		if tc.flags&8 != 0 {
			text += "ipv6 Direct Point to Point\n"
		}
		a, b := mapPeer(n, 1, now), parseGNBStatus(text)[0]
		if a.ConnectionType != b.ConnectionType || a.ConnectionStatus != b.ConnectionStatus || !a.LastSeen.Equal(b.LastSeen) || a.LatencyMs != b.LatencyMs || a.RxBytes != b.RxBytes || a.TxBytes != b.TxBytes || a.VirtualIP != b.VirtualIP || !a.ProxyStale || !a.ProxyRecovering || a.ProxyIngressOpen == nil || *a.ProxyIngressOpen {
			t.Fatalf("mismatch %+v", tc)
		}
	}
}

func TestNoCtlFallback(t *testing.T) {
	d := NewGNBDriver(1)
	d.ConfDir = t.TempDir()
	d.Exec = func(string, ...string) ([]byte, error) { t.Fatal("unexpected child"); return nil, nil }
	if d.IsAvailable() || d.Refresh() == nil || GnbPeerLinks(d.ConfDir) != nil {
		t.Fatal("missing map treated as available")
	}
}
