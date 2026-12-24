package lifecycle

import (
	"context"
	"sync/atomic"
	"testing"
)

func TestP67ControlStartup(t *testing.T) {
	s := NewSession(context.Background(), func() bool { return true })
	defer s.Stop()
	var changes, passes atomic.Int32
	delivered := make(chan struct{}, 2)
	c := Control{Session: s, Refresh: func(context.Context) { passes.Add(1) }, Changed: func() { changes.Add(1); delivered <- struct{}{} }}
	release := make(chan struct{})
	ready := c.Start(func(ctx context.Context) {
		select {
		case <-release:
		case <-ctx.Done():
		}
	})
	c.Event("bundle_changed", nil)
	c.Event("config_changed", nil)
	if changes.Load() != 0 {
		t.Fatal("event overtook startup")
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.Before = func(context.Context) { cancel() }
	c.Connected(ctx)
	if passes.Load() != 0 {
		t.Fatal("disconnected pass ran")
	}
	close(release)
	<-ready
	<-delivered
	c.Before = nil
	c.Connected(context.Background())
	s.Stop()
	c.Event("bundle_changed", nil)
	if changes.Load() != 1 || passes.Load() != 1 {
		t.Fatal(changes.Load(), passes.Load())
	}
}
