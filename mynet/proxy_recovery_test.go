package mynet

import (
	"encoding/binary"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHookVIPFromBundle(t *testing.T) {
	env := planEnv("gnb_tun", "gnb_tun")
	env.Gnb.Nodes = []domain.GnbNode{{NodeID: "193", TunAddress: "10.182.236.193/24"}}
	writeBundleAtHome(t, env)
	p := &domain.ProxyPolicy{Enabled: true, Exits: []domain.ProxyExit{{NodeID: "193", Enabled: true}}}
	if got := proxyExitVias(p); len(got) != 1 || got[0] != "10.182.236.193" {
		t.Fatal(got)
	}
}

func TestPCReloadBeforeRoutes(t *testing.T) {
	h := newSessionHarness(t)
	if err := saveCleanDNSList([]string{"1.1.1.1"}); err != nil {
		t.Fatal(err)
	}
	tun := "utun4"
	rc := orderedProxyApply(true, false, func() error { clear(h.fib); tun = "utun8"; return nil }, func() int {
		if err := h.s.sync(sessionRules("a.test"), tun, time.Now()); err != nil {
			t.Fatal(err)
		}
		return 0
	})
	if rc != 0 || h.fib["1.1.1.1/32"] != "utun8" {
		t.Fatal(rc, h.fib)
	}
}

func TestHookBlackholeRecovery(t *testing.T) {
	s, _, _ := newHookHarness(t)
	black, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer black.Close()
	primary := black.LocalAddr().String()
	s.rules.foreign = []string{primary, "10.0.0.2"}
	var attempts, backup atomic.Int32
	var recovered atomic.Bool
	s.forward = func(up string, q []byte, d time.Duration) ([]byte, error) {
		if up == primary {
			attempts.Add(1)
			if !recovered.Load() {
				return forwardDNSQuery(up, q, d)
			}
		} else if up == "10.0.0.2" {
			backup.Add(1)
		}
		return buildTestDNSAnswer(q, "192.0.2.4"), nil
	}
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 96; i++ {
		wg.Add(1)
		go func(id uint16) {
			defer wg.Done()
			q := buildDNSQueryMsg("a.test")
			binary.BigEndian.PutUint16(q, id)
			a := s.answer(q)
			if binary.BigEndian.Uint16(a) != id || a[3]&15 != 0 {
				t.Errorf("reply %x", a)
			}
		}(uint16(i))
	}
	buf := make([]byte, 512)
	black.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err := black.ReadFrom(buf); err != nil {
		t.Fatal(err)
	}
	if a := s.answer(buildDNSQueryMsg("direct.test")); a[3]&15 != 0 || backup.Load() != 0 {
		t.Error("domestic query blocked")
	}
	wg.Wait()
	if time.Since(start) > 1500*time.Millisecond || attempts.Load() != 1 || backup.Load() != 1 || s.pool.active != [2]int{} || len(s.pool.flights) != 0 {
		t.Fatal("flight", attempts.Load(), backup.Load(), s.pool.active)
	}
	s.answer(buildDNSQueryMsg("b.a.test"))
	if attempts.Load() != 1 || backup.Load() != 2 {
		t.Fatal("cooldown ignored")
	}
	h := s.pool.health[primary]
	h.Retry = time.Now().Unix() - 1
	s.pool.health[primary] = h
	recovered.Store(true)
	s.answer(buildDNSQueryMsg("c.a.test"))
	if attempts.Load() != 2 || backup.Load() != 2 || s.pool.health[primary].State != "healthy" {
		t.Fatal("probe failed")
	}
}

func TestHookPeerRebind(t *testing.T) {
	s, h, _ := newHookHarness(t)
	s.rules.peers = s.rules.foreign
	s.answer(buildDNSQueryMsg("a.test"))
	fresh := sessionRules("a.test")
	fresh.peers = []string{"10.0.0.2"}
	fresh.foreign = fresh.peers
	for _, dev := range []string{"utun5", "utun5"} {
		clear(h.fib)
		s.tun = func() string { return dev }
		if err := s.refresh(fresh, time.Now()); err != nil {
			t.Fatal(err)
		}
		if h.fib["192.0.2.4/32"] != dev || s.rules.upstreamsFor("a.test")[0] != "10.0.0.2" || len(s.cache.entries) > 0 {
			t.Fatal(h.fib)
		}
	}
}
