package mynet

import (
	"github.com/mynet-club/mynet_agent/mynet/upgrade"
	"strings"
	"testing"
	"time"
)

func TestInteractiveUpdate(t *testing.T) {
	p := upgrade.PlanV2{ID: strings.Repeat("a", 64), Generation: "gen-1", RequestedPackage: "gnb", Channel: "beta", Strategy: "components", ExpiresAt: time.Now().Add(time.Minute), Changes: []upgrade.ChangeV2{{Package: "gnb", From: "1.6.8", To: "1.6.9", Restart: []string{"mynet_gnb"}}}}
	var log strings.Builder
	for _, answer := range []string{"", "n", "maybe", "\n"} {
		if req, err := confirmPlan(p, strings.NewReader(answer), &log); req != nil || err != nil {
			t.Fatal(answer, err)
		}
	}
	req, err := confirmPlan(p, strings.NewReader("y\n"), &log)
	if err != nil || req == nil || !req.Confirmed || req.PlanID != p.ID || req.Package != "gnb" || req.Generation != p.Generation || req.Channel != "beta" || !strings.Contains(log.String(), "mynet_gnb") {
		t.Fatal(err, req)
	}
	p.ExpiresAt = time.Now().Add(-time.Minute)
	if req, err = confirmPlan(p, strings.NewReader("yes"), &log); err == nil || req != nil {
		t.Fatal("expired")
	}
}
