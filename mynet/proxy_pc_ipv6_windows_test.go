package mynet

import (
	"os"
	"testing"

	"github.com/go-ole/go-ole"

	"github.com/mynet-club/mynet_agent/mynet/detector"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// Read-only integration test, including the case of an inactive global session.
func TestWindowsNativeLive(t *testing.T) {
	if os.Getenv("MYNET_TEST_NATIVE_DNS") == "" {
		t.Skip("requires Windows test host with GNB and firewall")
	}
	t.Setenv("PATH", t.TempDir())
	for i := 0; i < 3; i++ {
		ready, err := windowsIPv6Ready()
		if err != nil {
			t.Fatal(err)
		}
		t.Log("IPv6 rules present:", ready)
	}
	ctx := detector.DetectionContext{}
	s, err := detector.NewWindowsSystemDetector().DetectSystem(ctx)
	if err != nil || s.Kernel == "" || s.Properties["build"] == "" || s.Uptime <= 0 {
		t.Fatal("system", err)
	}
	r, err := new(detector.WindowsRoutingDetector).DetectRouting(ctx)
	if err != nil || len(r.Routes) == 0 || r.DefaultIface == "" {
		t.Fatal("routing", err)
	}
	procs, err := utils.ScanGnbProcs()
	if err != nil || len(procs) == 0 || procs[0].ConfDir == "" {
		t.Fatal("GNB", len(procs), err)
	}
	t.Logf("build=%s routes=%d gnb=%d", s.Properties["build"], len(r.Routes), len(procs))
}

func TestWindowsNativeExistingBlock(t *testing.T) {
	name := os.Getenv("MYNET_TEST_INBOUND_BLOCK")
	if name == "" {
		t.Skip("requires an enabled inbound block rule")
	}
	t.Setenv("PATH", t.TempDir())
	ok, err := checkFirewallRules(func(rules *ole.IDispatch) (bool, error) {
		if ok, err := checkBlockRule(rules, name, 1); err != nil || !ok {
			return false, err
		}
		if ok, err := checkBlockRule(rules, name, 2); ok || err == nil {
			t.Error("wrong direction accepted")
		}
		return true, nil
	})
	if err != nil || !ok {
		t.Fatal("existing block", ok, err)
	}
}
