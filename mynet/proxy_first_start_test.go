package mynet

import (
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/driver"
	"github.com/mynet-club/mynet_agent/shared/domain"
)

// Use a loopback interface only as a read-only stand-in for a live TUN.
// All peer snapshots, DNS checks, driver writes and worker starts are fakes.
func setupFirstStart(t *testing.T) {
	t.Helper()
	setupExitProbeHome(t)
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var tun string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			tun = strconv.Itoa(iface.Index)
			break
		}
	}
	if tun == "" {
		t.Fatal("missing loopback")
	}
	writeBundleAtHome(t, planEnv(tun, tun))
	if err := SetDNSHookWanted(true); err != nil {
		t.Fatal(err)
	}
	if err := SetProxyExits([]domain.ProxyExit{
		{NodeID: "501", Order: 1, Enabled: true, Weight: 10},
		{NodeID: "502", Order: 2, Enabled: true, Weight: 10},
	}); err != nil {
		t.Fatal(err)
	}
	if liveHookTunDevice() == "" || len(currentProbeExits()) != 2 {
		t.Fatal("missing isolated tunnel or exits")
	}
	old := probeDNSResolutionReady
	t.Cleanup(func() { probeDNSResolutionReady = old })
	probeDNSResolutionReady = func() bool { return true }
}

func TestFirstStartAfterExitReload(t *testing.T) {
	setupFirstStart(t)
	reads := 0
	gnbExitPeerLinks = func(string) map[int64]driver.PeerLink {
		reads++
		if reads == 1 {
			// The interface and route exist before the first peer heartbeat.
			return map[int64]driver.PeerLink{501: {Link: "offline"}}
		}
		return map[int64]driver.PeerLink{502: {Link: "direct", LastPing: time.Now()}}
	}
	var order string
	probeDNSResolutionReady = func() bool { order += "dns "; return true }
	rc := startPCAcceleration("test", func(dry bool) error {
		if dry || reads < 2 {
			t.Fatal("projected before the peer was ready")
		}
		order += "project "
		return nil
	}, func(listen string) int {
		if listen != "test" {
			t.Fatal(listen)
		}
		order += "start"
		return 0
	})
	if rc != 0 || reads != 2 || order != "project dns start" {
		t.Fatalf("one enable: rc=%d peer snapshots=%d actions=%q", rc, reads, order)
	}
}

func TestFirstStartOfflineDeadline(t *testing.T) {
	setupFirstStart(t)
	reads := 0
	gnbExitPeerLinks = func(string) map[int64]driver.PeerLink {
		reads++
		return map[int64]driver.PeerLink{501: {Link: "offline"}}
	}
	if err := waitForAccelerationStart(50 * time.Millisecond); err != errWaitingNode {
		t.Fatalf("offline exit passed the gate: %v", err)
	}
	if reads > 2 || !DNSHookWanted() || dnsHookRunning() || DNSRestoreNeeded() {
		t.Fatalf("offline timeout must only preserve intent, snapshots=%d", reads)
	}
}

func TestFirstStartCancelledWhileWaiting(t *testing.T) {
	setupFirstStart(t)
	reads := 0
	gnbExitPeerLinks = func(string) map[int64]driver.PeerLink {
		reads++
		if reads == 1 {
			return map[int64]driver.PeerLink{501: {Link: "offline"}}
		}
		if err := SetDNSHookWanted(false); err != nil {
			t.Fatal(err)
		}
		return map[int64]driver.PeerLink{501: {Link: "direct", LastPing: time.Now()}}
	}
	rc := startPCAcceleration("test", func(bool) error {
		t.Fatal("projected after cancellation")
		return nil
	}, func(string) int {
		t.Fatal("started after cancellation")
		return 1
	})
	if rc != 0 || reads != 2 || DNSHookWanted() {
		t.Fatalf("cancellation ignored: rc=%d snapshots=%d", rc, reads)
	}
}

func TestFirstStartStillRequiresDNS(t *testing.T) {
	setupFirstStart(t)
	reads, projections, checks := 0, 0, 0
	gnbExitPeerLinks = func(string) map[int64]driver.PeerLink {
		reads++
		return map[int64]driver.PeerLink{501: {Link: "direct", LastPing: time.Now()}}
	}
	probeDNSResolutionReady = func() bool { checks++; return false }
	rc := startPCAcceleration("test", func(bool) error { projections++; return nil }, func(string) int {
		t.Fatal("started despite DNS being unavailable")
		return 1
	})
	if rc != 0 || reads != 1 || projections != 1 || checks != 1 || !DNSHookWanted() {
		t.Fatalf("rc=%d snapshots=%d projections=%d DNS checks=%d", rc, reads, projections, checks)
	}
}
