package main

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestSmartGatewaySupervisorLifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		mu      sync.Mutex
		ops     []string
		gw      = true
		attempt = 0
	)
	doneCh := make(chan struct{})
	run := func(argv []string) (any, error) {
		mu.Lock()
		defer mu.Unlock()
		if len(argv) != 3 || argv[0] != "proxy" || argv[1] != "gateway" {
			t.Errorf("unexpected argv: %v", argv)
			return nil, errors.New("bad argv")
		}
		ops = append(ops, argv[2])
		attempt++
		switch attempt {
		case 1:
			// Transient failure on startup: must stay on "startup" next tick.
			return map[string]any{"stdout": `{"failure":"请先启用网关节点"}`}, nil
		case 2:
			// Startup succeeds: next tick should run "reconcile".
			return map[string]any{"stdout": `{"success":true}`}, nil
		case 3:
			// Reconcile ran; simulate switching to pc mode next tick.
			gw = false
			return map[string]any{"stdout": `{"success":true}`}, nil
		case 4:
			// Back in gw mode: must run "startup" again.
			cancel()
			return map[string]any{"stdout": `{"success":true}`}, nil
		default:
			cancel()
			return map[string]any{"stdout": `{"success":true}`}, nil
		}
	}

	isGW := func() bool {
		mu.Lock()
		defer mu.Unlock()
		if !gw {
			// Flip back to gw on the tick after skipping once so we verify reset to "startup".
			gw = true
			return false
		}
		return true
	}

	go func() {
		runSmartGatewaySupervisor(ctx, 5*time.Millisecond, isGW, run)
		close(doneCh)
	}()

	select {
	case <-doneCh:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("supervisor did not exit in time")
	}

	mu.Lock()
	defer mu.Unlock()
	want := []string{"startup", "startup", "reconcile", "startup"}
	if len(ops) < len(want) {
		t.Fatalf("ops=%v want prefix %v", ops, want)
	}
	for i := range want {
		if ops[i] != want[i] {
			t.Fatalf("ops[%d]=%q want %q (all=%v)", i, ops[i], want[i], ops)
		}
	}
}
