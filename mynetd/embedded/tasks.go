package embedded

import (
	"context"
	"sync"
)

// Tasks owns cancellable host work that has no node or account (for example
// refreshing a public baseline). A stopped group must never be reused.
type Tasks struct {
	mu     sync.Mutex
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func NewTasks() *Tasks {
	ctx, cancel := context.WithCancel(context.Background())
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
func (t *Tasks) Stop() {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.cancel != nil {
		t.cancel()
	}
	t.mu.Unlock()
	t.wg.Wait()
}
