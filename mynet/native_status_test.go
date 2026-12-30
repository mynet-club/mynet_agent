//go:build linux || darwin || windows

package mynet

import (
	"net"
	"os"
	"testing"
	"time"
)

func TestNativeSystemSnapshot(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	nic, err := net.InterfaceByName(loopbackName(t))
	if err != nil {
		t.Fatal(err)
	}
	_, _, mtu, ok := ifaceStats(nic.Name)
	if !ok || mtu <= 0 {
		t.Fatalf("native counters missing on %s", nic.Name)
	}
	exists, _, text := statusRouteProbes()
	if text() == "" || !exists("127.0.0.1") {
		t.Fatalf("loopback missing from native route table on %s", nic.Name)
	}
	m := &Metrics{}
	collectSystemMetrics(m)
	if m.System.UptimeSec <= 0 || m.System.MemTotalMB == 0 || m.System.MemUsedMB == 0 || m.System.MemUsedMB > m.System.MemTotalMB || m.System.CPUPercent < 0 || m.System.CPUPercent > 100 || m.System.DiskUsedPercent <= 0 || m.System.DiskUsedPercent > 100 {
		t.Fatalf("unexpected system metrics: %+v", m.System)
	}
	if procUptimeSec(os.Getpid()) < 0 {
		t.Fatal("negative process uptime")
	}
}
func TestNativeCPUDelta(t *testing.T) {
	samples := []cpuJiffies{{100, 50}, {120, 55}}
	if got := sampleCPU(func() (cpuJiffies, bool) { s := samples[0]; samples = samples[1:]; return s, true }); got != 75 {
		t.Fatal(got)
	}
}

// Opt-in smoke test on a machine with a running node. No CLI, writes or raw map output.
func TestLiveNativeStatus(t *testing.T) {
	if os.Getenv("MYNET_TEST_LIVE_STATUS") != "1" {
		t.Skip("requires active local GNB")
	}
	t.Setenv("PATH", t.TempDir())
	for i := 0; i < 3; i++ {
		s := ComputeNodeStatus()
		if !s.ProcessUp || !s.TunUp || len(s.Peers) == 0 {
			t.Fatalf("node state=%v, peers=%d", s.State, len(s.Peers))
		}
		known := 0
		for _, p := range s.Peers {
			if p.Link != "" && p.Link != "unknown" {
				known++
			}
		}
		if known == 0 {
			t.Fatal("no peer evidence from native map")
		}
		if _, err := DNSHookStatusText(); err != nil {
			t.Fatal(err)
		}
		t.Logf("state=%s peers=%d known=%d", s.State, len(s.Peers), known)
		if i < 2 {
			time.Sleep(time.Second)
		}
	}
}
