package mynet

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"
)

// The lab responder returns marker A records for every name, including
// mynet-health.invalid. Run three idle intervals without waiting three minutes.
func TestSmartDNSWildcardControl(t *testing.T) {
	addr, hits := viewUpstream(t, "198.51.100.2")
	p := smartFixture()
	p.Local = []string{addr}
	s := newSmartDNSRuntime(p, nil)
	up := s.endpoints[smartBindKey("", "local", addr)]
	for k, item := range s.endpoints {
		if item != up {
			delete(s.endpoints, k)
		}
	}
	for i := 1; i <= 3; i++ {
		up.Lock()
		up.LastCheck = 0
		up.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		done := make(chan struct{})
		go func() { s.monitor(ctx); close(done) }()
		for up.snapshot().Samples < uint64(i) && ctx.Err() == nil {
			time.Sleep(time.Millisecond)
		}
		cancel()
		<-done
		t.Log(up.snapshot())
	}
	if hits.Load() != 6 {
		t.Fatal(hits.Load())
	}
	a := s.queryPool(context.Background(), "", "local", buildDNSQueryMsg("shop.sgtest.example"))
	if len(a) == 0 || hits.Load() != 7 || up.snapshot().State != "degraded" {
		t.Fatalf("answer=%d hits=%d health=%+v", len(a), hits.Load(), up.snapshot())
	}
}

func TestSmartDNSPrivateRecovery(t *testing.T) {
	addr, hits := viewUpstream(t, "10.0.0.2")
	p := smartFixture()
	p.PrivateUpstreams = []string{addr}
	s := newSmartDNSRuntime(p, nil)
	up := s.endpoints[smartBindKey("", "private", addr)]
	for i := 0; i < 3; i++ {
		up.observe(time.Now(), time.Second, errors.New("timeout"), false)
	}
	ask := func() []byte {
		return s.queryPool(context.Background(), "", "private", buildDNSQueryMsg("printer.lan"))
	}
	if ask() != nil || hits.Load() != 0 {
		t.Fatal("cooldown ignored")
	}
	up.cooldown = time.Now().Add(-time.Second)
	if ask() == nil || up.snapshot().State != "unavailable" || ask() == nil || up.snapshot().State != "healthy" || hits.Load() != 2 {
		t.Fatal(up.snapshot(), hits.Load())
	}
}

func TestSmartDNSFilterTerminal(t *testing.T) {
	for _, mode := range []string{"refused", "sinkhole", "nxdomain"} {
		t.Run(mode, func(t *testing.T) {
			c := viewSocket(t)
			if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			other, hits := viewUpstream(t, "198.51.100.9")
			p := smartFixture()
			p.Local = []string{c.LocalAddr().String(), other}
			s := newSmartDNSRuntime(p, nil)
			q := buildDNSQueryMsg("blocked.example")
			done := make(chan error, 1)
			go func() {
				buf := make([]byte, 512)
				n, peer, err := c.ReadFromUDP(buf)
				if err == nil {
					a := dnsFailure(buf[:n])
					switch mode {
					case "refused":
						a[3] = 0x85
					case "nxdomain":
						a[3] = 0x83
					case "sinkhole":
						a = buildTestDNSAnswerA(buf[:n], []string{"0.0.0.0"}, 60)
					}
					_, err = c.WriteToUDP(a, peer)
				}
				done <- err
			}()
			a := s.queryPool(context.Background(), "", "local", q)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if len(a) < 12 || hits.Load() != 0 || mode == "refused" && a[3]&15 != 5 || mode == "nxdomain" && a[3]&15 != 3 || mode == "sinkhole" && (!smartFilterAddress(a) || smartAnswerOK(q, a, false) || smartPositiveControl(a)) {
				t.Fatal(mode, a, hits.Load())
			}
		})
	}
}

func TestSmartDNSProbeScopeAndRecovery(t *testing.T) {
	addr, hits := viewUpstream(t, "198.51.100.6")
	p := smartFixture()
	p.PrivateDomains = []string{"example.com"}
	p.Trusted = []string{"invalid"} // No external dial even if the scope check regresses.
	p.Local = []string{addr}
	s := newSmartDNSRuntime(p, nil)
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond*100)
	defer cancel()
	s.monitor(ctx)
	if hits.Load() != 0 {
		t.Fatal("private control leaked")
	}
	up := &smartEndpoint{}
	now := time.Now()
	up.observe(now, time.Millisecond, errSmartNegative, true)
	up.observe(now.Add(time.Second), time.Millisecond, nil, false)
	up.observe(now.Add(31*time.Second), time.Millisecond, nil, true)
	if up.snapshot().State != "degraded" || up.snapshot().ProbeReason != "NEGATIVE_MISMATCH" {
		t.Fatal(up.snapshot())
	}
	up.observe(now.Add(61*time.Second), time.Millisecond, nil, true)
	if up.snapshot().State != "healthy" || up.snapshot().ProbeReason != "" {
		t.Fatal(up.snapshot())
	}
}

func TestSmartDNSCancelWire(t *testing.T) {
	c := viewSocket(t)
	defer c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := smartWire(ctx, c.LocalAddr().String(), "", buildDNSQueryMsg("shop.example"), false)
		done <- err
	}()
	if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.ReadFromUDP(make([]byte, 512)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled read succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("canceled socket remained open")
	}
}

func TestSmartDNSTruncatedQuestion(t *testing.T) {
	q := buildDNSQueryMsg("large.example")
	a := buildTestDNSAnswerA(q, []string{"198.51.100.3"}, 120)
	tc := smartTruncated(q, a)
	if len(tc) != len(q) || tc[2]&2 == 0 || !bytes.Equal(tc[4:], q[4:]) {
		t.Fatal(tc)
	}
}

// TCP fallback is the same question. A large valid response should be
// reused across the two transports, without forwarding it a second time.
func TestSmartDNSLargeUDPToTCP(t *testing.T) {
	upstream := viewSocket(t)
	gateway := viewSocket(t)
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: gateway.LocalAddr().(*net.UDPAddr).Port})
	if err != nil {
		t.Fatal(err)
	}
	p := smartFixture()
	p.AllowLocal = true
	p.Local = []string{upstream.LocalAddr().String()}
	s := newSmartDNSRuntime(p, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	done := make(chan error, 3)
	go func() { done <- s.udp(ctx, gateway, false) }()
	go func() { done <- s.tcp(ctx, tcp, false) }()
	go func() {
		wire := make([]byte, 512)
		n, peer, err := upstream.ReadFromUDP(wire)
		if err == nil {
			var ips []string
			for i := 1; i <= 40; i++ {
				ips = append(ips, fmt.Sprintf("198.51.100.%d", i))
			}
			_, err = upstream.WriteToUDP(buildTestDNSAnswerA(wire[:n], ips, 120), peer)
		}
		done <- err
	}()
	defer func() {
		cancel()
		gateway.Close()
		tcp.Close()
		upstream.Close()
		for i := 0; i < 3; i++ {
			if e := <-done; e != nil && !errors.Is(e, net.ErrClosed) {
				t.Error(e)
			}
		}
	}()
	q := buildDNSQueryMsg("large.example")
	a, err := smartWire(ctx, gateway.LocalAddr().String(), "", q, false)
	if err != nil || !smartAnswerOK(q, a, false) || len(extractDNSAnswerAIDs(a)) != 40 || s.cache.hits.Load() != 1 || s.cache.misses.Load() != 1 {
		t.Fatal(err, len(a), s.cache.hits.Load(), s.cache.misses.Load())
	}
}

func TestSmartDNSCNAMEAndPolicyTypes(t *testing.T) {
	q := buildDNSQueryMsg("shop.example.com")
	// A CNAME pointing back to its own owner is not a usable chain.
	a := append(append([]byte(nil), q...), 0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 0x0c)
	a[2] = 0x81
	binary.BigEndian.PutUint16(a[6:], 1)
	if smartAnswerOK(q, a, false) {
		t.Fatal("accepted cyclic CNAME")
	}
	p := smartFixture()
	s := newSmartDNSRuntime(p, nil)
	s.transports = nil // Any attempt to send a dynamic non-A query is an error.
	for _, typ := range []uint16{28, 64, 65} {
		binary.BigEndian.PutUint16(q[len(q)-4:], typ)
		resp := s.answer(context.Background(), netip.MustParseAddr("192.0.2.11"), false, q)
		if len(resp) < 12 || resp[3]&15 != 2 || s.cache.misses.Load() != 0 {
			t.Fatal(typ, resp)
		}
	}
}

func TestSmartDNSPortConflictLeavesResolver(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	t.Setenv("MYNET_CONFIG_HOME", t.TempDir())
	t.Setenv("MYNET_DATA_HOME", t.TempDir())
	old, hits := viewUpstream(t, "10.0.0.5")
	spare := viewSocket(t)
	p := smartFixture()
	p.Listen = spare.LocalAddr().String()
	p.ProtectedListen = old
	spare.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := runSmartDNS(ctx, p, nil); !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatal(err)
	}
	if _, err := os.Stat(smartStatusPath()); !os.IsNotExist(err) {
		t.Fatal("false readiness", err)
	}
	for _, network := range []string{"udp4", "tcp4"} {
		if network == "udp4" {
			u, err := net.ListenPacket(network, p.Listen)
			if err != nil {
				t.Fatal(err)
			}
			u.Close()
		} else {
			l, err := net.Listen(network, p.Listen)
			if err != nil {
				t.Fatal(err)
			}
			l.Close()
		}
	}
	q := buildDNSQueryMsg("printer.lan")
	a, err := smartWire(ctx, old, "", q, false)
	if err != nil || !smartAnswerOK(q, a, true) || hits.Load() != 1 {
		t.Fatal(err, hits.Load())
	}
}

func TestSmartDNSDomainFailureIsolated(t *testing.T) {
	c := viewSocket(t)
	if err := c.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	p := smartFixture()
	p.Local = []string{c.LocalAddr().String()}
	s := newSmartDNSRuntime(p, nil)
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 512)
		for i := 0; i < 4; i++ {
			n, peer, err := c.ReadFromUDP(buf)
			if err != nil {
				done <- err
				return
			}
			name, err := parseDNSQuestion(buf[:n])
			if err != nil {
				done <- err
				return
			}
			a := dnsFailure(buf[:n])
			if name == "valid.example" {
				a = buildTestDNSAnswerA(buf[:n], []string{"198.51.100.12"}, 60)
			}
			if _, err := c.WriteToUDP(a, peer); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for i := 0; i < 3; i++ {
		if s.queryPool(context.Background(), "", "local", buildDNSQueryMsg("broken.example")) != nil {
			t.Fatal("accepted SERVFAIL")
		}
	}
	q := buildDNSQueryMsg("valid.example")
	if !smartAnswerOK(q, s.queryPool(context.Background(), "", "local", q), false) {
		t.Fatal("unrelated name lost")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
