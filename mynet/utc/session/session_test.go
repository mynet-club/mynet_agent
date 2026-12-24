package session

import (
	"sync/atomic"
	"testing"
)

type testWorker struct {
	poll    func() Result
	stopped atomic.Bool
}

func (w *testWorker) Poll(bool) Result { return w.poll() }
func (w *testWorker) Stop()            { w.stopped.Store(true) }

func TestStopBarrierAndLateCallbacks(t *testing.T) {
	var owner Owner
	entered, release := make(chan struct{}), make(chan struct{})
	var writes atomic.Int32
	w := &testWorker{poll: func() Result {
		close(entered)
		<-release
		writes.Add(1)
		return Result{State: Ready}
	}}
	current := func() bool { return true }
	open := func() (Worker, error) { return w, nil }
	gen, e := owner.Start(current, open)
	if e != nil || gen == 0 {
		t.Fatal(gen, e)
	}
	if _, e := owner.Start(current, open); e == nil {
		t.Fatal("duplicate session")
	}
	done := make(chan Result, 1)
	go func() { done <- owner.Tick(gen, true) }()
	<-entered
	stopping, stopped := make(chan struct{}), make(chan struct{})
	go func() { close(stopping); owner.Stop(gen); close(stopped) }()
	<-stopping
	select {
	case <-stopped:
		t.Fatal("stop passed active poll")
	default:
	}
	close(release)
	<-stopped
	if (<-done).State != Ready || writes.Load() != 1 || !w.stopped.Load() {
		t.Fatal("stop did not join writer")
	}
	if owner.Tick(gen, true).State != Rejected {
		t.Fatal("stopped writer")
	}
	next := &testWorker{poll: func() Result { return Result{State: Waiting} }}
	gen2, e := owner.Start(current, func() (Worker, error) { return next, nil })
	if e != nil || gen == gen2 {
		t.Fatal(gen2, e)
	}
	defer owner.Stop(gen2)
	owner.Stop(gen)
	if owner.Tick(gen, true).State != Rejected || owner.Tick(gen2, true).State != Waiting || next.stopped.Load() || writes.Load() != 1 {
		t.Fatal("late callback crossed generations")
	}
}

func TestIdentityChangeAndUnknownState(t *testing.T) {
	for _, point := range []string{"open", "poll", "unknown", "down"} {
		t.Run(point, func(t *testing.T) {
			var owner Owner
			active := true
			w := &testWorker{poll: func() Result {
				if point == "poll" {
					active = false
				}
				if point == "unknown" {
					return Result{State: 255}
				}
				return Result{State: Ready}
			}}
			gen, e := owner.Start(func() bool { return active }, func() (Worker, error) {
				if point == "open" {
					active = false
				}
				return w, nil
			})
			if point == "open" {
				if e == nil || gen != 0 || !w.stopped.Load() {
					t.Fatal("changed during open")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			defer owner.Stop(gen)
			if owner.Tick(gen, point != "down").State != Rejected {
				t.Fatal("unsafe result")
			}
			active = true
			if owner.Tick(gen, true).State != Rejected {
				t.Fatal("revived invalidated generation")
			}
		})
	}
}
