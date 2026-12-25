package mynet

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func buildTestDNSAnswerWithTTL(query []byte, ip string, ttl uint32) []byte {
	ans := buildTestDNSAnswer(query, ip)
	if len(ans) >= 12 {
		// 改写 Answer 段 A 记录的 TTL（最后 10 字节前 4 字节）
		if len(ans) >= 10 {
			binary.BigEndian.PutUint32(ans[len(ans)-10:len(ans)-6], ttl)
		}
	}
	return ans
}

func TestDNSHookCachesDomesticQueries(t *testing.T) {
	var calls atomic.Int32
	s := &dnsHookServer{
		rules: &dnsHookRules{
			proxied:  map[string]bool{"github.com": true},
			direct:   map[string]bool{},
			domestic: []string{"223.5.5.5"},
		},
		pins:  newPCProxySession(),
		cache: newDNSRespCache(),
		tun:   func() string { return "utun9" },
		forward: func(_ string, q []byte, _ time.Duration) ([]byte, error) {
			calls.Add(1)
			return buildTestDNSAnswerWithTTL(q, "220.181.38.148", 60), nil
		},
	}

	q1 := buildTestDNSQuery("baidu.com")
	q1[0], q1[1] = 0x11, 0x22
	a1 := s.answer(q1)
	if len(a1) < 12 || a1[3]&15 != 0 {
		t.Fatalf("first domestic query failed: %x", a1)
	}
	q2 := buildTestDNSQuery("baidu.com")
	q2[0], q2[1] = 0x33, 0x44
	a2 := s.answer(q2)
	if len(a2) < 12 || a2[0] != 0x33 || a2[1] != 0x44 {
		t.Fatalf("second domestic query ID mismatch: %x", a2)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected domestic query cached (1 upstream call), got %d", calls.Load())
	}
	st := s.cache.stats()
	if st.Hits != 1 || st.Misses != 1 {
		t.Fatalf("unexpected cache stats: %+v", st)
	}
}

func TestDNSHookServeStaleWhenUpstreamsFail(t *testing.T) {
	var fail atomic.Bool
	s := &dnsHookServer{
		rules: &dnsHookRules{
			proxied:  map[string]bool{},
			direct:   map[string]bool{},
			domestic: []string{"223.5.5.5"},
		},
		pins:  newPCProxySession(),
		cache: newDNSRespCache(),
		tun:   func() string { return "utun9" },
		forward: func(_ string, q []byte, _ time.Duration) ([]byte, error) {
			if fail.Load() {
				return nil, errors.New("network unreachable")
			}
			return buildTestDNSAnswerWithTTL(q, "114.114.114.114", 1), nil
		},
	}

	q := buildTestDNSQuery("stale.example.cn")
	key := dnsCacheKey("stale.example.cn", 1)
	a1 := s.answer(q)
	if len(a1) < 12 || a1[3]&15 != 0 {
		t.Fatalf("initial query failed")
	}

	// 手动把缓存项推进到已过期但仍在 stale grace 窗口内
	s.cache.mu.Lock()
	e := s.cache.entries[key]
	e.expires = time.Now().Add(-2 * time.Second)
	e.staleTill = time.Now().Add(2 * time.Minute)
	s.cache.entries[key] = e
	s.cache.mu.Unlock()

	fail.Store(true)
	q2 := buildTestDNSQuery("stale.example.cn")
	q2[0], q2[1] = 0xAA, 0xBB
	a2 := s.answer(q2)
	if len(a2) < 12 || a2[3]&15 != 0 || a2[0] != 0xAA || a2[1] != 0xBB {
		t.Fatalf("expected serve-stale reply, got rcode=%d", a2[3]&15)
	}
	if ips := extractDNSAnswerAIDs(a2); len(ips) != 1 || ips[0] != "114.114.114.114" {
		t.Fatalf("unexpected stale IPs: %v", ips)
	}
	if s.cache.stats().StaleHits != 1 {
		t.Fatalf("expected stale_hits=1, got %+v", s.cache.stats())
	}
}

func TestDNSPoolHedgedMultiPathWinsSlowPrimary(t *testing.T) {
	var primaryCalls, secondaryCalls atomic.Int32
	s := &dnsHookServer{
		rules: &dnsHookRules{
			proxied: map[string]bool{"github.com": true},
			direct:  map[string]bool{},
			foreign: []string{"1.1.1.1", "8.8.8.8"},
		},
		pins:       newPCProxySession(),
		cache:      newDNSRespCache(),
		hedgeDelay: 25 * time.Millisecond,
		tun:        func() string { return "utun9" },
		forward: func(up string, q []byte, _ time.Duration) ([]byte, error) {
			if up == "1.1.1.1" {
				primaryCalls.Add(1)
				time.Sleep(180 * time.Millisecond)
				return buildTestDNSAnswerWithTTL(q, "192.0.2.1", 60), nil
			}
			secondaryCalls.Add(1)
			return buildTestDNSAnswerWithTTL(q, "192.0.2.2", 60), nil
		},
	}

	start := time.Now()
	ans := s.lookup("github.com", buildTestDNSQuery("github.com"))
	elapsed := time.Since(start)
	if ans == nil {
		t.Fatal("expected hedged lookup to succeed")
	}
	if ips := extractDNSAnswerAIDs(ans); len(ips) != 1 || ips[0] != "192.0.2.2" {
		t.Fatalf("expected fast secondary 192.0.2.2 to win, got %v", ips)
	}
	if elapsed > 120*time.Millisecond {
		t.Fatalf("hedged lookup too slow: %v", elapsed)
	}
	if s.pool.hedgedWins.Load() != 1 {
		t.Fatalf("expected hedged_wins=1, got %d", s.pool.hedgedWins.Load())
	}
	if primaryCalls.Load() != 1 || secondaryCalls.Load() != 1 {
		t.Fatalf("expected both upstreams called once, got primary=%d secondary=%d", primaryCalls.Load(), secondaryCalls.Load())
	}
}

func TestDNSPoolAllOpenRecoversImmediatelyAfterWake(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	s := &dnsHookServer{
		rules: &dnsHookRules{
			proxied:  map[string]bool{},
			direct:   map[string]bool{},
			domestic: []string{"223.5.5.5", "119.29.29.29"},
		},
		pins:       newPCProxySession(),
		cache:      newDNSRespCache(),
		hedgeDelay: 20 * time.Millisecond,
		tun:        func() string { return "utun9" },
		forward: func(_ string, q []byte, _ time.Duration) ([]byte, error) {
			if fail.Load() {
				return nil, errors.New("offline")
			}
			return buildTestDNSAnswerWithTTL(q, "223.5.5.5", 60), nil
		},
	}

	// 第一次查询：全部上游失败并进入熔断 open 状态
	if ans := s.lookup("wake.test", buildTestDNSQuery("wake.test")); ans != nil {
		t.Fatalf("expected nil when offline, got %x", ans)
	}
	// 网络立刻恢复（如休眠唤醒 / 切 Wi-Fi）：即使在 31s 熔断窗口内，全熔断必须 fail-open 探测并立刻恢复
	fail.Store(false)
	ans := s.lookup("wake.test", buildTestDNSQuery("wake.test"))
	if ans == nil {
		t.Fatal("expected immediate fail-open recovery when all upstreams were open")
	}
}

func TestDoHTransportPoolReusesConnections(t *testing.T) {
	var newConns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buildTestDNSAnswerWithTTL(q, "1.2.3.4", 60))
	}))
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			newConns.Add(1)
		}
	}
	srv.StartTLS()
	defer srv.Close()

	// 注入测试服务器 TLS Transport 到全局池，验证多次查询复用同一条连接
	old := defaultDNSTransportPool.transport
	defaultDNSTransportPool.mu.Lock()
	defaultDNSTransportPool.transport = srv.Client().Transport.(*http.Transport).Clone()
	defaultDNSTransportPool.mu.Unlock()
	t.Cleanup(func() {
		defaultDNSTransportPool.mu.Lock()
		defaultDNSTransportPool.transport = old
		defaultDNSTransportPool.mu.Unlock()
	})

	for i := 0; i < 5; i++ {
		ans, err := forwardDoHQuery(srv.URL, buildTestDNSQuery("pool.example.com"), 2*time.Second)
		if err != nil {
			t.Fatalf("DoH query %d failed: %v", i, err)
		}
		if ips := extractDNSAnswerAIDs(ans); len(ips) != 1 || ips[0] != "1.2.3.4" {
			t.Fatalf("unexpected DoH answer: %v", ips)
		}
	}
	if newConns.Load() != 1 {
		t.Fatalf("expected persistent DoH pool to reuse 1 connection across 5 queries, got %d connections", newConns.Load())
	}
}

func TestForwardDNSQueryFallsBackToTCPOnTruncation(t *testing.T) {
	// 启动同端口 UDP + TCP 假 DNS 服务器：UDP 回 TC=1 截断包，TCP 回完整 A 记录
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	addr := tcpLn.Addr().String()
	udpConn, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Skipf("unable to bind matching UDP port %s: %v", addr, err)
	}
	defer udpConn.Close()

	go func() {
		buf := make([]byte, 512)
		n, peer, rerr := udpConn.ReadFrom(buf)
		if rerr != nil || n < 12 {
			return
		}
		resp := buildTestDNSAnswerWithTTL(buf[:n], "198.51.100.1", 60)
		resp[2] |= 0x02 // TC=1 truncated
		_, _ = udpConn.WriteTo(resp, peer)
	}()
	go func() {
		c, aerr := tcpLn.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		var hdr [2]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		q := make([]byte, binary.BigEndian.Uint16(hdr[:]))
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		resp := buildTestDNSAnswerWithTTL(q, "198.51.100.99", 60)
		out := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(out[0:2], uint16(len(resp)))
		copy(out[2:], resp)
		_, _ = c.Write(out)
	}()

	ans, err := forwardDNSQuery(addr, buildTestDNSQuery("big.example.com"), 2*time.Second)
	if err != nil {
		t.Fatalf("forwardDNSQuery with TC fallback failed: %v", err)
	}
	if ans[2]&0x02 != 0 {
		t.Fatalf("expected non-truncated TCP reply, got TC=1")
	}
	if ips := extractDNSAnswerAIDs(ans); len(ips) != 1 || ips[0] != "198.51.100.99" {
		t.Fatalf("expected TCP answer 198.51.100.99, got %v", ips)
	}
}
