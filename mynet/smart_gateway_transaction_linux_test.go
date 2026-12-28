//go:build linux && !android

package mynet

import (
	"encoding/json"
	"errors"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"os"
	"path/filepath"
	"testing"
)

type sgTestExecutor struct {
	plan                          string
	live, failVerify, failRestore bool
}

func (x *sgTestExecutor) apply(g domain.GatewayIntent, force bool) error {
	if !g.Enabled && x.failRestore {
		return errors.New("restore failed")
	}
	x.live = g.Enabled
	return nil
}
func (x *sgTestExecutor) verify(g domain.GatewayIntent) error {
	if x.failVerify {
		return errors.New("driver ack missing")
	}
	return nil
}
func (x *sgTestExecutor) inspect(g domain.GatewayIntent) (map[string]any, error) {
	return map[string]any{"plan_id": x.plan}, nil
}
func (x *sgTestExecutor) fingerprint(g domain.GatewayIntent) string { return x.plan }

func TestSmartGatewayTransaction(t *testing.T) {
	for _, mode := range []string{"confirm", "timeout", "reboot", "drift", "verify", "recovery", "revert"} {
		t.Run(mode, func(t *testing.T) {
			c := sgContext{dir: t.TempDir(), now: 100, state: sgJournal{Version: 1, Active: domain.DefaultGatewayIntent()}}
			ex := &sgTestExecutor{plan: "a"}
			g := domain.DefaultGatewayIntent()
			g.Enabled = true
			r := sgRequest{Candidate: &g, Plan: "stale"}
			if _, err := c.execute(ex, "trial", r); err == nil || ex.live {
				t.Fatal("stale preview accepted")
			}
			r.Plan = "a"
			if _, err := c.execute(ex, "trial", r); err != nil || !ex.live {
				t.Fatal(err)
			}
			if _, err := c.execute(ex, "trial", r); err == nil {
				t.Fatal("overlapping trial")
			}
			reload := func() {
				t.Helper()
				data, e := os.ReadFile(filepath.Join(c.dir, "gateway-intent-v1.json"))
				if e != nil {
					t.Fatal(e)
				}
				c.state = sgJournal{}
				if e = json.Unmarshal(data, &c.state); e != nil {
					t.Fatal(e)
				}
			}
			reload()
			r.ID = c.state.Trial.ID
			op := "confirm"
			switch mode {
			case "timeout":
				c.now = 160
			case "reboot":
				op = "startup"
			case "drift":
				ex.plan = "b"
			case "verify":
				ex.failVerify = true
			case "revert":
				op = "revert"
			case "recovery":
				ex.failRestore = true
				if _, err := c.execute(ex, "revert", r); err == nil {
					t.Fatal("rollback failure hidden")
				}
				reload()
				if c.state.Trial.Phase != "recovering" {
					t.Fatal("missing recovery record")
				}
				ex.failRestore = false
				op = "reconcile"
			}
			_, err := c.execute(ex, op, r)
			if (err != nil) != (mode == "timeout" || mode == "drift" || mode == "verify") {
				t.Fatalf("operation error %v", err)
			}
			reload()
			confirmed := mode == "confirm"
			if c.state.Trial != nil || c.state.Active.Enabled != confirmed || ex.live != confirmed || (c.state.Revision == 1) != confirmed {
				t.Fatalf("journal mismatch %+v", c.state)
			}
			if confirmed || mode == "revert" {
				if _, err := c.execute(ex, op, r); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
