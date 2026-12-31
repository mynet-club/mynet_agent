package mynet

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/driver"
	"github.com/mynet-club/mynet_agent/shared/domain"
)

func setupExitProbeHome(t *testing.T) {
	t.Helper()
	t.Setenv("MYNET_HOME", t.TempDir())
	t.Setenv("MYNET_DATA_HOME", "")
	t.Setenv("MYNET_CONFIG_HOME", "")
	resetExitProbeMemory()
	// 默认不打真 gnb_ctl / wg
	gnbExitPeerLinks = func(string) map[int64]driver.PeerLink { return nil }
	wgExitPeerLive = func(int64) (wgPeerLive, bool) { return wgPeerLive{}, false }
	t.Cleanup(func() {
		resetExitProbeMemory()
		gnbExitPeerLinks = driver.GnbPeerLinks
		wgExitPeerLive = probeWGPeerLive
		_ = os.Remove(dnsHookExitProbeFile())
	})
}

func TestProbeExitOnceEmpty(t *testing.T) {
	setupExitProbeHome(t)
	res := probeExitOnce("", "", time.Now())
	if res.Reachable {
		t.Fatal("空出口不得判可达")
	}
	if res.Method != "none" {
		t.Fatalf("method=%q want none", res.Method)
	}
}

func TestProbeGnbExitUsesLastPing(t *testing.T) {
	setupExitProbeHome(t)
	now := time.Unix(1700000100, 0)
	last := now.Add(-10 * time.Second)
	gnbExitPeerLinks = func(string) map[int64]driver.PeerLink {
		return map[int64]driver.PeerLink{
			1001: {NodeID: 1001, Overlay: "10.0.0.8", Link: "direct", LatencyMs: 1.5, LastPing: last},
		}
	}
	res := probeExitOnce("1001", "10.0.0.8", now)
	if res.Method != "gnb_map" || res.Driver != "gnb" {
		t.Fatalf("driver=%s method=%s", res.Driver, res.Method)
	}
	if !res.Reachable {
		t.Fatalf("新鲜 lastping 应可达: %+v", res)
	}
	if res.RTTMs != 1.5 {
		t.Fatalf("rtt=%v want 1.5", res.RTTMs)
	}
	if res.LastPing.Unix() != last.Unix() {
		t.Fatalf("lastping=%v want %v", res.LastPing, last)
	}
	if res.AgeMs != 10000 {
		t.Fatalf("age_ms=%d want 10000", res.AgeMs)
	}
}

func TestProbeGnbExitStaleLastPingUnreachable(t *testing.T) {
	setupExitProbeHome(t)
	now := time.Unix(1700000100, 0)
	gnbExitPeerLinks = func(string) map[int64]driver.PeerLink {
		return map[int64]driver.PeerLink{
			1001: {NodeID: 1001, Link: "direct", LastPing: now.Add(-5 * time.Minute)},
		}
	}
	res := probeExitOnce("1001", "", now)
	if res.Reachable {
		t.Fatalf("过期 lastping 不得判可达: %+v", res)
	}
	if res.Error == "" {
		t.Fatal("应写明不可达原因")
	}
}

func TestProbeGnbExitOfflineUnreachable(t *testing.T) {
	setupExitProbeHome(t)
	now := time.Unix(1700000100, 0)
	gnbExitPeerLinks = func(string) map[int64]driver.PeerLink {
		return map[int64]driver.PeerLink{
			1001: {NodeID: 1001, Link: "offline", LastPing: now.Add(-2 * time.Second)},
		}
	}
	res := probeExitOnce("1001", "", now)
	if res.Reachable {
		t.Fatal("offline 链路不得判可达")
	}
	if !strings.Contains(res.Error, "offline") {
		t.Fatalf("error=%q", res.Error)
	}
}

func TestProbeGnbExitMatchByOverlay(t *testing.T) {
	setupExitProbeHome(t)
	now := time.Unix(1700000100, 0)
	last := now.Add(-3 * time.Second)
	gnbExitPeerLinks = func(string) map[int64]driver.PeerLink {
		return map[int64]driver.PeerLink{
			42: {NodeID: 42, Overlay: "10.9.9.9", Link: "relay", LastPing: last},
		}
	}
	// nodeID 对不上时按 via 认
	res := probeExitOnce("999", "10.9.9.9", now)
	if !res.Reachable || res.NodeID != "42" {
		t.Fatalf("应按 overlay 认出 42: %+v", res)
	}
}

func TestProbeWgExitHandshake(t *testing.T) {
	setupExitProbeHome(t)
	now := time.Unix(1700000100, 0)
	// gnb 表空 → 落到 wg
	hs := now.Add(-30 * time.Second)
	wgExitPeerLive = func(id int64) (wgPeerLive, bool) {
		if id != 77 {
			return wgPeerLive{}, false
		}
		return wgPeerLive{Online: true, LastHandshake: hs}, true
	}
	res := probeExitOnce("77", "10.1.1.1", now)
	if res.Method != "wg_show" || res.Driver != "wireguard" {
		t.Fatalf("driver=%s method=%s", res.Driver, res.Method)
	}
	if !res.Reachable {
		t.Fatalf("新鲜 handshake 应可达: %+v", res)
	}
	if res.LastHandshake.Unix() != hs.Unix() {
		t.Fatalf("last_handshake=%v", res.LastHandshake)
	}
}

func TestProbeWgExitNoHandshake(t *testing.T) {
	setupExitProbeHome(t)
	now := time.Unix(1700000100, 0)
	wgExitPeerLive = func(int64) (wgPeerLive, bool) {
		return wgPeerLive{Online: false, LastHandshake: time.Time{}}, true
	}
	res := probeExitOnce("77", "", now)
	if res.Reachable {
		t.Fatal("无 handshake 不得判可达")
	}
}

func TestProbeExitNoDriverPeer(t *testing.T) {
	setupExitProbeHome(t)
	res := probeExitOnce("55", "10.2.2.2", time.Now())
	if res.Reachable {
		t.Fatal("找不到 peer 不得判可达")
	}
	if res.Error == "" {
		t.Fatal("应有错误说明")
	}
}

func TestExitProbeConsecutiveFailsAccumulate(t *testing.T) {
	setupExitProbeHome(t)
	base := time.Unix(1700000000, 0)
	recordExitProbe(ExitProbeResult{NodeID: "9", Reachable: false, Error: "x", At: base})
	recordExitProbe(ExitProbeResult{NodeID: "9", Reachable: false, Error: "x", At: base.Add(time.Second)})
	got, ok := LoadExitProbeResult()
	if !ok {
		t.Fatal("应有结果")
	}
	if got.ConsecutiveFails != 2 {
		t.Fatalf("fails=%d want 2", got.ConsecutiveFails)
	}
	recordExitProbe(ExitProbeResult{NodeID: "9", Reachable: true, At: base.Add(2 * time.Second)})
	got, _ = LoadExitProbeResult()
	if got.ConsecutiveFails != 0 {
		t.Fatalf("成功后 fails 应清零，得到 %d", got.ConsecutiveFails)
	}
}

func TestExitProbePublishOnTransition(t *testing.T) {
	setupExitProbeHome(t)
	p := ExitProbeResult{NodeID: "9", PCOrder: 1, Reachable: true, At: time.Now().UTC()}
	read := func() ExitProbeResult {
		b, err := os.ReadFile(dnsHookExitProbeFile())
		if err != nil {
			t.Fatal(err)
		}
		var r ExitProbeResult
		if err = json.Unmarshal(b, &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	recordExitProbe(p)
	recordExitProbe(p)
	if read().Probed != 1 {
		t.Fatal("stable snapshot rewritten")
	}
	p.PCOrder = 2
	recordExitProbe(p)
	if read().PCOrder != 2 {
		t.Fatal("missed priority change")
	}
	p.PCOrder = 0
	p.Reachable = false
	recordExitProbe(p)
	if read().Reachable {
		t.Fatal("missed failure")
	}
}

func TestLoadExitProbeResultFromDisk(t *testing.T) {
	setupExitProbeHome(t)
	path := dnsHookExitProbeFile()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	payload := ExitProbeResult{NodeID: "8", Target: "10.1.2.3", Driver: "gnb", Method: "gnb_map", Reachable: true, RTTMs: 12.5, At: time.Now().UTC()}
	b, _ := json.Marshal(payload)
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	resetExitProbeMemory()
	got, ok := LoadExitProbeResult()
	if !ok {
		t.Fatal("应从磁盘读到")
	}
	if got.NodeID != "8" || !got.Reachable {
		t.Fatalf("got=%+v", got)
	}
}

func TestFormatExitProbeStatusEmpty(t *testing.T) {
	setupExitProbeHome(t)
	line := FormatExitProbeStatus(ExitProbeResult{}, false)
	if !strings.Contains(line, "reachable=false") || !strings.Contains(line, "method=none") {
		t.Fatalf("空状态行形状不对: %s", line)
	}
	if !strings.Contains(line, "monitoring=false") {
		t.Fatalf("空状态行须带 monitoring=false（托盘据此显示「未监测」）: %s", line)
	}
}

func TestFormatExitProbeStatusGnb(t *testing.T) {
	setupExitProbeHome(t)
	res := ExitProbeResult{
		NodeID: "1001", Target: "10.0.0.8", Driver: "gnb", Method: "gnb_map",
		Link: "direct", Reachable: true, RTTMs: 1.5, AgeMs: 200,
	}
	line := FormatExitProbeStatus(res, true)
	for _, want := range []string{
		"node=1001", "target=10.0.0.8", "driver=gnb", "method=gnb_map",
		"link=direct", "monitoring=true", "reachable=true", "rtt_ms=1.5", "age_ms=200",
	} {
		if !strings.Contains(line, want) {
			t.Fatalf("状态行缺 %q: %s", want, line)
		}
	}
}

func TestProbeMultiExitsActiveTierAndWeightShare(t *testing.T) {
	setupExitProbeHome(t)
	now := time.Unix(1700000100, 0)
	gnbExitPeerLinks = func(string) map[int64]driver.PeerLink {
		return map[int64]driver.PeerLink{
			1001: {NodeID: 1001, Overlay: "10.0.0.1", Link: "direct", LatencyMs: 5.0, LastPing: now.Add(-5 * time.Second)},
			1002: {NodeID: 1002, Overlay: "10.0.0.2", Link: "direct", LatencyMs: 8.0, LastPing: now.Add(-4 * time.Second)},
			1003: {NodeID: 1003, Overlay: "10.0.0.3", Link: "offline", LatencyMs: 0, LastPing: now.Add(-120 * time.Second)},
			1004: {NodeID: 1004, Overlay: "10.0.0.4", Link: "relay", LatencyMs: 25.0, LastPing: now.Add(-3 * time.Second)},
		}
	}
	exits := []domain.ProxyExit{
		{NodeID: "1001", Via: "10.0.0.1", Weight: 70, Order: 1, Enabled: true},
		{NodeID: "1002", Via: "10.0.0.2", Weight: 30, Order: 1, Enabled: true},
		{NodeID: "1003", Via: "10.0.0.3", Weight: 50, Order: 0, Enabled: true}, // 离线，order=0 不生效
		{NodeID: "1004", Via: "10.0.0.4", Weight: 10, Order: 2, Enabled: true}, // 备用层
		{NodeID: "1005", Via: "10.0.0.5", Weight: 10, Order: 0, Enabled: false},
	}
	sum := ProbeMultiExits(exits, now)
	if !sum.HasActiveExit || sum.ActiveOrder != 1 {
		t.Fatalf("expected active order=1, got has=%v order=%d", sum.HasActiveExit, sum.ActiveOrder)
	}
	if sum.TotalReachable != 3 || sum.TotalConfigured != 5 {
		t.Fatalf("counts mismatch: %+v", sum)
	}
	if !sum.Entries[0].ActiveTier || sum.Entries[0].EffectiveWeightShare < 0.699 || sum.Entries[0].EffectiveWeightShare > 0.701 {
		t.Fatalf("entry 0 share mismatch: %+v", sum.Entries[0])
	}
	if !sum.Entries[1].ActiveTier || sum.Entries[1].EffectiveWeightShare < 0.299 || sum.Entries[1].EffectiveWeightShare > 0.301 {
		t.Fatalf("entry 1 share mismatch: %+v", sum.Entries[1])
	}
	if sum.Entries[2].ActiveTier || sum.Entries[3].ActiveTier || sum.Entries[4].ActiveTier {
		t.Fatalf("unexpected active tier flags: %+v", sum.Entries)
	}
}

func TestExitPriorityAndIngressRecovery(t *testing.T) {
	setupExitProbeHome(t)
	now := time.Now()
	closed := false
	peers := map[int64]driver.PeerLink{}
	for _, id := range []int64{11, 22, 33} {
		peers[id] = driver.PeerLink{NodeID: id, Link: "direct", LastPing: now}
	}
	calls := 0
	gnbExitPeerLinks = func(string) map[int64]driver.PeerLink { calls++; return peers }
	source := []domain.ProxyExit{{NodeID: "33", Order: 2, Enabled: true}, {NodeID: "22", Order: 1, Enabled: true}, {NodeID: "11", Order: 0, Enabled: true}, {NodeID: "44", Order: 3, Enabled: true}}
	plan := domain.RuntimeExits(source, true)
	if len(plan) != 3 || plan[0].NodeID != "11" || source[2].Order != 0 {
		t.Fatal(plan, source)
	}
	check := func(order int) {
		t.Helper()
		calls = 0
		sum := ProbeMultiExits(plan, now)
		if sum.currentProbe(true).PCOrder != max(order, 0) || sum.currentProbe(false).PCOrder != 0 {
			t.Fatal("wrong tray priority")
		}
		if calls != 1 || sum.ActiveOrder != order || sum.HasActiveExit != (order != -1) {
			t.Fatalf("calls=%d summary=%+v", calls, sum)
		}
	}
	check(1)
	p := peers[11]
	p.ProxyStale = true
	peers[11] = p
	check(2)
	p.ProxyStale = false
	p.ProxyIngressOpen = &closed
	peers[11] = p
	check(2)
	delete(peers, 22)
	check(3)
	delete(peers, 33)
	check(-1)
	closed = true
	p.ProxyRecovering = true
	peers[11] = p
	check(1)
	peers[22] = driver.PeerLink{NodeID: 22, Link: "direct", LastPing: now}
	check(2)
	p.ProxyRecovering = false
	peers[11] = p
	check(1)
}

func TestExitProbeFastPathZeroFallbackAndSlowPathDeadlockRecovery(t *testing.T) {
	setupExitProbeHome(t)
	origLinks := gnbExitPeerLinks
	origFallback := exitFallbackProbe
	t.Cleanup(func() {
		gnbExitPeerLinks = origLinks
		exitFallbackProbe = origFallback
		resetExitFallbackCache()
	})

	now := time.Now()
	exits := []domain.ProxyExit{
		{NodeID: "11", Via: "10.182.236.180", Order: 1, Enabled: true},
		{NodeID: "22", Via: "10.182.236.188", Order: 2, Enabled: true},
		{NodeID: "33", Via: "10.182.236.193", Order: 3, Enabled: true},
	}

	// 1. Fast Path：至少 1 个出口在 gnb.map 可达时，必须 0 次调用 fallback，即使主出口 ProxyStale。
	fallbackCalls := 0
	exitFallbackProbe = func(ip string, _ time.Duration) (bool, float64) {
		fallbackCalls++
		return true, 12.5
	}
	peers := map[int64]driver.PeerLink{
		11: {NodeID: 11, Overlay: "10.182.236.180", Link: "direct", LastPing: now, ProxyStale: true},
		22: {NodeID: 22, Overlay: "10.182.236.188", Link: "direct", LastPing: now},
		33: {NodeID: 33, Overlay: "10.182.236.193", Link: "direct", LastPing: now, ProxyStale: true},
	}
	gnbExitPeerLinks = func(string) map[int64]driver.PeerLink { return peers }
	sum := ProbeMultiExits(exits, now)
	if fallbackCalls != 0 || !sum.HasActiveExit || sum.ActiveOrder != 2 {
		t.Fatalf("fast path expected 0 fallback calls and active order 2, got calls=%d sum=%+v", fallbackCalls, sum)
	}

	// 2. 全员不可达（3 台全 ProxyStale/stale，但其中 11 明确 ingress closed，22/33 实际可 ping 通）：
	//    11 不得被绕过；22/33 通过 Slow Path 恢复，且 15s 内重复探测命中缓存不再调 fallback。
	closed := false
	peers = map[int64]driver.PeerLink{
		11: {NodeID: 11, Overlay: "10.182.236.180", Link: "direct", LastPing: now, ProxyIngressOpen: &closed},
		22: {NodeID: 22, Overlay: "10.182.236.188", Link: "direct", LastPing: now.Add(-90 * time.Second)},
		33: {NodeID: 33, Overlay: "10.182.236.193", Link: "direct", LastPing: now, ProxyStale: true},
	}
	probedIPs := map[string]int{}
	exitFallbackProbe = func(ip string, _ time.Duration) (bool, float64) {
		fallbackCalls++
		probedIPs[ip]++
		return true, 24.3
	}
	sum = ProbeMultiExits(exits, now)
	if !sum.HasActiveExit || sum.ActiveOrder != 2 || sum.TotalReachable != 2 {
		t.Fatalf("slow path recovery failed: %+v", sum)
	}
	if probedIPs["10.182.236.180"] != 0 {
		t.Fatalf("ingress closed exit must not be probed: %+v", probedIPs)
	}
	if sum.Entries[1].Method != "gnb_map+ping" || sum.Entries[1].RTTMs != 24.3 {
		t.Fatalf("expected gnb_map+ping method, got %+v", sum.Entries[1])
	}
	callsAfterFirst := fallbackCalls
	// 10s 内连续探测 5 次必须全部走缓存，0 额外 ping。
	for i := 1; i <= 5; i++ {
		s2 := ProbeMultiExits(exits, now.Add(time.Duration(i*2)*time.Second))
		if !s2.HasActiveExit || s2.ActiveOrder != 2 {
			t.Fatalf("cached recovery lost at tick %d: %+v", i, s2)
		}
	}
	if fallbackCalls != callsAfterFirst {
		t.Fatalf("expected cached fallback within TTL, calls grew %d -> %d", callsAfterFirst, fallbackCalls)
	}

	// 3. 真断网退避节流：全部 ping 不通时，15s 冷却 -> 30s 退避，绝不刷 CPU。
	resetExitFallbackCache()
	fallbackCalls = 0
	exitFallbackProbe = func(ip string, _ time.Duration) (bool, float64) {
		fallbackCalls++
		return false, 0
	}
	t0 := now.Add(5 * time.Minute)
	if s := ProbeMultiExits(exits, t0); s.HasActiveExit {
		t.Fatalf("expected unreachable when all pings fail: %+v", s)
	}
	if fallbackCalls != 2 { // 22 和 33（11 是 ingress closed）
		t.Fatalf("expected 2 initial probes, got %d", fallbackCalls)
	}
	// 10s 后仍在 15s 退避期，不能再发包。
	ProbeMultiExits(exits, t0.Add(10*time.Second))
	if fallbackCalls != 2 {
		t.Fatalf("expected throttled within 15s backoff, got %d", fallbackCalls)
	}
	// 16s 后允许第 2 轮探测，退避翻倍为 30s。
	ProbeMultiExits(exits, t0.Add(16*time.Second))
	if fallbackCalls != 4 {
		t.Fatalf("expected 2nd probe after 15s, got %d", fallbackCalls)
	}
	// 再过 20s（距第 2 轮 < 30s）必须继续节流。
	ProbeMultiExits(exits, t0.Add(36*time.Second))
	if fallbackCalls != 4 {
		t.Fatalf("expected throttled within 30s backoff, got %d", fallbackCalls)
	}
}
