package mynet

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

func viewSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func viewUpstream(t *testing.T, ip string) (string, *atomic.Int32) {
	t.Helper()
	c := viewSocket(t)
	var hits atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			hits.Add(1)
			resp := buildTestDNSAnswerA(buf[:n], []string{ip}, 120)
			if _, err := c.WriteToUDP(resp, from); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		c.Close()
		<-done
	})
	return c.LocalAddr().String(), &hits
}

func TestGatewayDNSViewUDP(t *testing.T) {
	const ipA, ipB = "198.51.100.101", "198.51.100.102"
	upA, countA := viewUpstream(t, ipA)
	upB, countB := viewUpstream(t, ipB)
	ups := map[uint64]string{101: upA, 102: upB}
	s := NewGatewayDNSServer(domain.GatewayDNSConfig{DirectUpstreams: []string{upA}}, nil, nil)
	in, a, b, unknown := viewSocket(t), viewSocket(t), viewSocket(t), viewSocket(t)
	addrA, addrB := netip.MustParseAddr("192.0.2.11"), netip.MustParseAddr("192.0.2.12")
	// Only the test adapter uses loopback ports to label synthetic LAN devices.
	loopback := func(c *net.UDPConn) netip.AddrPort {
		addr := c.LocalAddr().(*net.UDPAddr).AddrPort()
		return netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	}
	peers := map[netip.AddrPort]netip.Addr{loopback(a): addrA, loopback(b): addrB}
	install := func(revision, exitA, exitB uint64) {
		t.Helper()
		pins, err := domain.NewGatewayPins(revision, []domain.GatewayBinding{
			{LAN: "office", Source: addrA, Device: "d1", DefaultExit: 103, GroupExit: exitA},
			{LAN: "office", Source: addrB, Device: "d2", DefaultExit: 103, GroupExit: exitA, DeviceExit: exitB},
		})
		if err != nil {
			t.Fatal(err)
		}
		s.SetViewResolver(func(peer netip.AddrPort) (GatewayDNSView, bool) {
			pin, ok := pins.Lookup("office", peers[peer])
			return GatewayDNSView{ID: pin.View, Upstream: ups[pin.Exit]}, ok
		})
	}
	install(1, 101, 102)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.servePacket(ctx, in) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})

	check := func(c *net.UDPConn, id uint16, want string) {
		t.Helper()
		q := buildDNSQueryMsg("shop.test")
		binary.BigEndian.PutUint16(q, id)
		if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := c.WriteToUDP(q, in.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		n, from, err := c.ReadFromUDP(buf)
		if err != nil || n < 12 || from.String() != in.LocalAddr().String() || binary.BigEndian.Uint16(buf) != id {
			t.Fatalf("unexpected response id=%d size=%d from=%v err=%v", id, n, from, err)
		}
		ips := extractDNSAnswerAIDs(buf[:n])
		rcode := buf[3] & 15
		t.Logf("query=%d peer=%v shop.test. ips=%v rcode=%d", id, c.LocalAddr(), ips, rcode)
		if want == "" {
			if rcode != 2 || len(ips) != 0 {
				t.Fatalf("unbound peer got %v rcode=%d", ips, rcode)
			}
		} else if rcode != 0 || len(ips) != 1 || ips[0] != want {
			t.Fatalf("got %v rcode=%d want %s", ips, rcode, want)
		}
	}
	count := func(want int32) {
		t.Helper()
		if x, y := countA.Load(), countB.Load(); x != want || y != want {
			t.Fatalf("upstream hits %d/%d, want %d each", x, y, want)
		}
		t.Logf("upstream hits=%d each", want)
	}
	check(a, 1, ipA)
	check(b, 2, ipB)
	check(b, 3, ipB)
	check(a, 4, ipA)
	check(unknown, 5, "")
	count(1)
	install(2, 102, 101)
	check(a, 6, ipB)
	check(b, 7, ipA)
	check(a, 8, ipB)
	check(b, 9, ipA)
	count(2)
}

func TestGatewayDNSViewStale(t *testing.T) {
	s := NewGatewayDNSServer(domain.GatewayDNSConfig{}, nil, nil)
	resolve := func(netip.AddrPort) (GatewayDNSView, bool) {
		return GatewayDNSView{ID: "a", Upstream: "127.0.0.1:1953"}, true
	}
	s.SetViewResolver(resolve)
	q := buildDNSQueryMsg("shop.test")
	if resp := s.Answer(q); len(resp) < 12 || resp[3]&15 != 2 {
		t.Fatal("query without a source must fail")
	}
	calls := 0
	s.forward = func(_ string, query []byte, _ time.Duration) ([]byte, error) {
		calls++
		if calls == 1 {
			s.SetViewResolver(resolve)
		}
		return buildTestDNSAnswerA(query, []string{"198.51.100.101"}, 120), nil
	}
	peer := netip.MustParseAddrPort("192.0.2.11:53000")
	if resp := s.answerFrom(q, peer); len(resp) < 12 || resp[3]&15 != 2 {
		t.Fatal("reply from retired generation must fail")
	}
	if resp := s.answerFrom(q, peer); len(extractDNSAnswerAIDs(resp)) != 1 || calls != 2 {
		t.Fatal("retired reply populated current cache")
	}
}
