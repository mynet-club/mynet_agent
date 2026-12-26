package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/gateway/probecoord"
	"github.com/mynet-club/mynet_agent/shared/probe"
)

// Isolated Linux only. Inject verified reports at the scheduler boundary.
// The trigger and data path come from real TUN devices.
func TestProbePath(t *testing.T) {
	mode := os.Getenv("MYNET_TEST_PATH")
	if mode == "" {
		t.Skip("needs isolated TUN fixture")
	}
	root := t.TempDir()
	s := NewServer("http://127.0.0.1", "")
	s.AutoProbe = true
	s.RequireProbeNAT(true)
	for _, id := range []string{"2", "3"} {
		s.Registry().Register(id)
		s.Registry().MarkVerified(id)
		defer s.Registry().Unregister(id)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 110*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-u", "probe_path.py", root, mode)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	var last time.Time
	started := false
	for {
		select {
		case e := <-done:
			if e != nil {
				t.Fatal(e)
			}
			if !started {
				t.Fatal("no TUN demand")
			}
			return
		case now := <-tick.C:
			if !started {
				b, _ := os.ReadFile(filepath.Join(root, "2", "probe.need"))
				if !strings.Contains(string(b), " 3") {
					continue
				}
				started = true
			} else if now.Sub(last) < time.Second {
				continue
			}
			last = now
			for id := uint64(2); id <= 3; id++ {
				k := probecoord.Key{Tenant: 1, Network: 7, Node: id}
				s.Probes.Beat(k, true, false, now)
				nat := "SYM_SEQ"
				if id == 3 && mode == "mixed" {
					nat = "CONE"
				}
				if mode == "random" {
					nat = "SYM_RAND"
				}
				s.scheduler.Report(k, fmt.Sprintf(`{"epoch":"1111111111111111","nat":"%s","nat_until":%d,"need":[%d]}`, nat, now.Unix()+75, 5-id), now)
			}
			if e := s.publishProbe(nil, filepath.Join(root, "index"), now); e != nil {
				t.Fatal(e)
			}
			for id := uint64(2); id <= 3; id++ {
				k := probecoord.Key{Tenant: 1, Network: 7, Node: id}
				var p probe.Policy
				if e := json.Unmarshal([]byte(s.nodePolicy(k, now)), &p); e != nil {
					t.Fatal(e)
				}
				if e := p.Write(filepath.Join(root, fmt.Sprint(id), "probe.policy"), id, now); e != nil {
					t.Fatal(e)
				}
			}
		}
	}
}
