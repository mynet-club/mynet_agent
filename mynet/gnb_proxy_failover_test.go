package mynet

import (
	"github.com/mynet-club/mynet_agent/mynet/driver"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"testing"
	"time"
)

func TestGNBProxyMixedVersionFailover(t *testing.T) {
	setupExitProbeHome(t)
	now := time.Now()
	exits := []domain.ProxyExit{{NodeID: "11", Order: 1, Enabled: true}, {NodeID: "22", Order: 2, Enabled: true}, {NodeID: "33", Order: 3, Enabled: true}}
	peers := map[int64]driver.PeerLink{}
	for _, id := range []int64{11, 22, 33} {
		peers[id] = driver.PeerLink{NodeID: id, Link: "direct", LastPing: now}
	}
	calls := 0
	gnbExitPeerLinks = func(string) map[int64]driver.PeerLink { calls++; return peers }
	check := func(order int) {
		t.Helper()
		calls = 0
		s := ProbeMultiExits(exits, now)
		if calls != 1 || s.ActiveOrder != order || s.HasActiveExit != (order >= 0) {
			t.Fatalf("calls=%d summary=%+v", calls, s)
		}
		for _, e := range s.Entries {
			if e.ActiveTier != (e.Order == order) {
				t.Fatal(e)
			}
		}
	}
	p := peers[11]
	p.LastPing = now.Add(-60 * time.Second)
	peers[11] = p
	check(1)
	p.LastPing = now.Add(-61 * time.Second)
	peers[11] = p
	check(2)
	p.LastPing = now
	p.ProxyStale = true
	peers[11] = p
	check(2)
	open := false
	p.ProxyStale = false
	p.ProxyIngressOpen = &open
	peers[11] = p
	check(2)
	backup := peers[22]
	delete(peers, 22)
	check(3)
	delete(peers, 33)
	check(-1)
	open = true
	p.ProxyRecovering = true
	peers[11] = p
	check(1)
	peers[22] = backup
	check(2)
	p.ProxyRecovering = false
	peers[11] = p
	check(1)
}
