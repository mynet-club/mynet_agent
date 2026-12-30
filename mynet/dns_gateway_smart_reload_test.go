package mynet

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"
)

// Replace a live plan without a signal. The first query after each atomic
// rename must use the new upstream, even if the old answer was cached.
func TestSmartDNSLivePlanReplacement(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	t.Setenv("MYNET_CONFIG_HOME", t.TempDir())
	t.Setenv("MYNET_DATA_HOME", t.TempDir())
	a, _ := viewUpstream(t, "198.51.100.2")
	b, _ := viewUpstream(t, "198.51.100.3")
	u, v := viewSocket(t), viewSocket(t)
	p := smartFixture()
	p.Listen, p.ProtectedListen = u.LocalAddr().String(), v.LocalAddr().String()
	u.Close()
	v.Close()
	p.AllowLocal = true
	p.Local = []string{a}
	if err := SaveSmartDNSPlan(p); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(smartPlanPath())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	done := make(chan error, 1)
	go func(initial SmartDNSPlan) { done <- runSmartDNS(ctx, initial, st) }(p)
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	for {
		if _, err := LoadSmartDNSStatus(); err == nil {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("listener not ready")
		}
		time.Sleep(time.Millisecond)
	}
	q := buildDNSQueryMsg("reload.example")
	for i, addr := range []string{a, b, a, b} {
		if i > 0 {
			p.Generation++
			p.Local = []string{addr}
			if err := SaveSmartDNSPlan(p); err != nil {
				t.Fatal(err)
			}
		}
		answer, err := smartWire(ctx, p.Listen, "", q, false)
		if err != nil || !bytes.HasSuffix(answer, []byte{198, 51, 100, byte(2 + i%2)}) {
			t.Fatalf("generation %d: %x %v", p.Generation, answer, err)
		}
	}
}
