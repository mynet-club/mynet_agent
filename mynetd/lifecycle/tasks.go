// Package lifecycle owns cancellable work shared by daemon and embedded hosts.
package lifecycle

import (
	"context"
	"sync"
)

// Tasks admits work until cancellation, then joins every admitted task.
// A task may call Cancel on its group, but only an external owner may Stop it.
type Tasks struct {
	mu     sync.Mutex
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func New(parent context.Context) *Tasks {
	ctx, cancel := context.WithCancel(parent)
	return &Tasks{ctx: ctx, cancel: cancel}
}

func (t *Tasks) enter() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ctx == nil || t.ctx.Err() != nil {
		return false
	}
	t.wg.Add(1)
	return true
}

// Go and Do refuse work after Stop. A task must not call Stop on its own group.
func (t *Tasks) Go(fn func(context.Context)) bool {
	if !t.enter() {
		return false
	}
	go func() { defer t.wg.Done(); fn(t.ctx) }()
	return true
}
func (t *Tasks) Do(fn func(context.Context)) bool {
	if !t.enter() {
		return false
	}
	defer t.wg.Done()
	fn(t.ctx)
	return true
}
func (t *Tasks) Context() context.Context { return t.ctx }

func (t *Tasks) Cancel() {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.cancel != nil {
		t.cancel()
	}
	t.mu.Unlock()
}

func (t *Tasks) Stop() {
	if t == nil {
		return
	}
	t.Cancel()
	t.wg.Wait()
}
