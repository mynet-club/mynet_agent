package driver

import (
	"fmt"
	"testing"
	"time"
)

// f5cbfff lacks proxy fields. feb157b emits flags only when set.
func TestGNBProxyStatusMixedVersions(t *testing.T) {
	now := time.Now().Unix()
	node := func(id int, flags string) string {
		return fmt.Sprintf("node %d\n%stun_ipv4 10.1.0.%d\naddr4_update_ts_sec:%d\nipv4 Direct Point to Point\n", id, flags, id, now)
	}
	peers := parseGNBStatus(node(11, "proxy_stale:1\nproxy_ingress:closed\n") + node(22, "") + node(33, "proxy_recovering:1\nproxy_ingress:open\n") + node(44, "proxy_ingress:unknown\n"))
	if len(peers) != 4 {
		t.Fatal(peers)
	}
	for i, p := range peers {
		if linkFromStatus(p) != "direct" || p.LastSeen.Unix() != now || p.ProxyStale != (i == 0) || p.ProxyRecovering != (i == 2) {
			t.Fatalf("peer %d: %+v", i, p)
		}
		if i == 1 || i == 3 {
			if p.ProxyIngressOpen != nil {
				t.Fatal("missing/unknown ingress must stay unset")
			}
		} else if p.ProxyIngressOpen == nil || *p.ProxyIngressOpen != (i == 2) {
			t.Fatalf("bad ingress for %d", i)
		}
	}
}
