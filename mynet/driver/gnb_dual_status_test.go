package driver

import (
	"fmt"
	"testing"
	"time"
)

func TestGNBDirectRelayTransitionsAndStaleLatencyCleared(t *testing.T) {
	now := time.Now().Unix()
	// 1) 直连切换到中继：addr4 过期，relay 新鲜 → 判定 relay 且清零历史直连延迟
	outRelay := fmt.Sprintf("node 2\naddr4_ping_latency_usec 32000\nipv4 Direct Point to Point\nipv6 InDirect\naddr4_update_ts_sec:%d\naddr6_update_ts_sec:0\nrelay_rx_ts_sec:%d\n", now-120, now-3)
	pRelay := parseGNBStatus(outRelay)[0]
	if got := ConnectionStatusFromLink(linkFromStatus(pRelay)); got != "relay" {
		t.Fatalf("direct->relay got %q want relay", got)
	}
	if pRelay.LatencyMs != 0 {
		t.Fatalf("relay should not carry stale direct latency, got %v", pRelay.LatencyMs)
	}

	// 2) 中继恢复直连：addr4 新于 relay → 判定 direct 且保留实时延迟
	outDirect := fmt.Sprintf("node 2\naddr4_ping_latency_usec 51000\nipv4 Direct Point to Point\nipv6 InDirect\naddr4_update_ts_sec:%d\naddr6_update_ts_sec:0\nrelay_rx_ts_sec:%d\n", now-2, now-20)
	pDirect := parseGNBStatus(outDirect)[0]
	if got := ConnectionStatusFromLink(linkFromStatus(pDirect)); got != "direct" {
		t.Fatalf("relay->direct got %q want direct", got)
	}
	if pDirect.LatencyMs != 51 {
		t.Fatalf("direct latency got %v want 51", pDirect.LatencyMs)
	}

	// 3) 直连但延迟缺失（0）→ 仍判定 direct
	outZeroLat := fmt.Sprintf("node 2\naddr4_ping_latency_usec 0\nipv4 Direct Point to Point\nipv6 InDirect\naddr4_update_ts_sec:%d\naddr6_update_ts_sec:0\nrelay_rx_ts_sec:0\n", now-1)
	pZero := parseGNBStatus(outZeroLat)[0]
	if got := ConnectionStatusFromLink(linkFromStatus(pZero)); got != "direct" {
		t.Fatalf("zero-latency direct got %q want direct", got)
	}
}
