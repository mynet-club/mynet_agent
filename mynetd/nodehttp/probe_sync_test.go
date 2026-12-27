package nodehttp

import (
	"context"
	"fmt"
	"github.com/mynet-club/mynet_agent/shared/probe"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestProbeDemandBudget(t *testing.T) {
	var p syncPlan
	now := time.Unix(1000, 0)
	for i := 0; i < 65; i++ {
		got := p.due(now.Add(time.Duration(i)*time.Second), []string{"3", "2"}, false)
		if got != (i == 0 || i == 3 || i == 9 || i == 21) {
			t.Fatalf("unexpected wake at %d", i)
		}
	}
	if p.due(now.Add(66*time.Second), nil, false) {
		t.Fatal("idle wake")
	}
	if !p.due(now.Add(67*time.Second), nil, true) || p.due(now.Add(68*time.Second), nil, true) || !p.due(now.Add(70*time.Second), nil, false) {
		t.Fatal("lost or duplicate hint")
	}
}
func TestProbeSyncOrderAndOrigin(t *testing.T) {
	dir := t.TempDir()
	c := Client{ProbeDir: dir}
	if err := os.WriteFile(filepath.Join(dir, "probe.enabled"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	current := true
	r := Request{Node: "2", Current: func() bool { return current }}
	base := "https://test.invalid/v1/relay"
	h := http.Header{}
	h.Set(probe.SyncHeader, "1")
	until := time.Now().Unix() + 30
	h.Set(probe.Header, fmt.Sprintf(`{"until":%d,"pairs":[{"A":2,"B":3,"ticket":7}]}`, until))
	if c.fast.allowed(base, time.Now()) {
		t.Fatal("no negotiation")
	}
	if err := c.acceptPolicy(ctx, r, 1, base, true, h); err != nil {
		t.Fatal(err)
	}
	if !c.fast.allowed(base, time.Now()) || c.fast.allowed(base+"2", time.Now()) || c.fast.allowed(base, time.Now().Add(91*time.Second)) {
		t.Fatal("origin or ttl")
	}
	revoked := h.Clone()
	revoked.Set(probe.Header, fmt.Sprintf(`{"until":%d,"pairs":[]}`, until))
	if err := c.acceptPolicy(ctx, r, 3, base, false, revoked); err != nil {
		t.Fatal(err)
	}
	if c.acceptPolicy(ctx, r, 2, base, true, h) == nil {
		t.Fatal("late heartbeat overwrote revocation")
	}
	current = false
	if c.acceptPolicy(ctx, r, 4, base, false, h) == nil {
		t.Fatal("retired generation")
	}
	data, err := os.ReadFile(filepath.Join(dir, "probe.policy"))
	if err != nil || string(data) != fmt.Sprintf("probe-v1 %d 0\n", until) {
		t.Fatal("stale installation")
	}
	current = true
	revoked.Del(probe.SyncHeader)
	if err := c.acceptPolicy(ctx, r, 5, base, true, revoked); err != nil || c.fast.allowed(base, time.Now()) {
		t.Fatal("legacy heartbeat")
	}
}

func TestProbeSyncOrdinaryAndFlood(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1000, 0)
	for file, data := range map[string]string{"probe.enabled": "probe-v1", "ordinary.conf": "peer 4\n", "probe.need": "need-v1 1000 4 3 +4"} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	need, done, _, ok := readDemand(dir, now)
	if !ok || len(need) != 1 || need[0] != "3" || len(done) != 1 || done[0] != "4" {
		t.Fatal(need, done)
	}
	var p syncPlan
	n := 0
	for i := 0; i < 30; i++ {
		if p.due(now.Add(time.Duration(i)*time.Second), nil, true) {
			n++
		}
	}
	if n != 6 || !p.due(now.Add(30*time.Second), nil, false) {
		t.Fatal("hint budget", n)
	}
}

func TestProbeSyncExcludesUTCExportAndBlocked(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	for file, data := range map[string]string{
		"probe.enabled": "probe-v1+native\n",
		"probe.need":    fmt.Sprintf("need-v1 %d 3 4 5 +6", now.Unix()),
		"utc.status":    "status-v1 scope inst 2 boot 1 1 RUNNING 9\npeer 3 11 1 APPLIED POLICY_LOADED x y\npeer 4 12 1 BLOCKED REQUIRES_NEW_GENERATION x y\npeer 5 13 1 APPLIED EXPLICIT_DIRECT x y\npeer 6 14 1 APPLIED POLICY_LOADED x y\npeer 7 15 1 APPLIED POLICY_LOADED x y\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	need, done, _, ok := readDemand(dir, now)
	if !ok || fmt.Sprint(need) != "[5]" || fmt.Sprint(done) != "[6 3 4 7]" {
		t.Fatal(need, done)
	}
	until := now.Unix() + 30
	raw := fmt.Sprintf(`{"until":%d,"pairs":[{"A":2,"B":3,"ticket":1},{"A":4,"B":2,"ticket":2},{"A":2,"B":5,"ticket":3}]}`, until)
	if err := installProbe(dir, "2", raw, func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "probe.policy"))
	if err != nil || string(data) != fmt.Sprintf("probe-v2 %d 1\n2 5 3\n", until) {
		t.Fatal(string(data), err)
	}
}

func TestReboundReschedulesOutstandingDemandWithinBudget(t *testing.T) {
	var p syncPlan
	now := time.Unix(1000, 0)
	need := []string{"2"}
	for _, sec := range []int{0, 3, 9, 21} {
		if !p.due(now.Add(time.Duration(sec)*time.Second), need, false) {
			t.Fatalf("no request at %d", sec)
		}
	}
	p.rebound()
	if p.due(now.Add(22*time.Second), need, false) {
		t.Fatal("rebind bypassed minimum spacing")
	}
	if !p.due(now.Add(24*time.Second), need, false) || !p.due(now.Add(27*time.Second), need, false) {
		t.Fatal("same peer stayed in backoff on the new network")
	}
	p.rebound()
	if p.requests != 6 || !p.window.Equal(now.Add(30*time.Second)) {
		t.Fatal("rebind reset the request budget")
	}
	if p.due(now.Add(31*time.Second), nil, false) {
		t.Fatal("rebind created traffic without local demand")
	}
}
