// Package session serializes the lifetime of one host-owned UTC synchronizer.
// It has no dependency on a VPN driver, filesystem, native library or transport.
package session

import (
	"errors"
	"sync"
)

type State uint8

const (
	Rejected State = iota // includes stale or unknown generations
	Waiting
	Ready
)

type Result struct {
	State State
	Stage int // diagnostic only, never an authorization decision
}

// Worker is driven synchronously. Stop must join any work it owns.
// Callbacks must not reenter their Owner.
type Worker interface {
	Poll(running bool) Result
	Stop()
}

// Owner's zero value is idle. Keep one per host, across reconnects.
// A generation is local to this Owner and must never be persisted.
type Owner struct {
	mu         sync.Mutex
	generation uint64
	worker     Worker
	current    func() bool
	rejected   bool
}

var ErrUnavailable = errors.New("UTC session unavailable")

// Start reserves the sole writer before opening it. current must validate the
// same immutable account, tenant, node and configuration directory each time.
func (o *Owner) Start(current func() bool, open func() (Worker, error)) (uint64, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.worker != nil || o.generation == ^uint64(0) || current == nil || open == nil || !current() {
		return 0, ErrUnavailable
	}
	w, err := open()
	if err != nil {
		return 0, err
	}
	if w == nil {
		return 0, ErrUnavailable
	}
	if !current() {
		w.Stop()
		return 0, ErrUnavailable
	}
	o.generation++
	o.worker, o.current, o.rejected = w, current, false
	return o.generation, nil
}

func (o *Owner) Tick(generation uint64, running bool) Result {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.worker == nil || generation != o.generation || o.rejected {
		return Result{}
	}
	if !running || !o.current() {
		o.rejected = true
		return Result{}
	}
	result := o.worker.Poll(running)
	if !o.current() || (result.State != Ready && result.State != Waiting) {
		o.rejected = true
		return Result{Stage: result.Stage}
	}
	return result
}

// Stop is a barrier. A delayed stop for another generation has no effect.
func (o *Owner) Stop(generation uint64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.worker != nil && generation == o.generation {
		o.worker.Stop()
		o.worker, o.current = nil, nil
	}
}
