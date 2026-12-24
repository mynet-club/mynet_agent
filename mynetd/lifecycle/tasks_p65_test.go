package lifecycle

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestP65CancelStopRejectAndJoin(t *testing.T) {
	tasks := New(context.Background())
	started, release := make(chan struct{}), make(chan struct{})
	if !tasks.Go(func(ctx context.Context) { close(started); <-ctx.Done(); <-release }) {
		t.Fatal("Go rejected before cancel")
	}
	<-started
	tasks.Cancel()
	if err := tasks.Context().Err(); err == nil {
		t.Fatal("Cancel did not cancel context")
	}
	if tasks.Go(func(context.Context) { t.Error("late Go ran") }) {
		t.Fatal("Go accepted after Cancel")
	}
	if tasks.Do(func(context.Context) { t.Error("late Do ran") }) {
		t.Fatal("Do accepted after Cancel")
	}
	stopped := make(chan struct{})
	go func() { tasks.Stop(); close(stopped) }()
	select {
	case <-stopped:
		t.Fatal("Stop returned before admitted task")
	case <-time.After(25 * time.Millisecond):
	}
	close(release)
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("Stop failed to join task")
	}
	if tasks.Go(func(context.Context) {}) || tasks.Do(func(context.Context) {}) {
		t.Fatal("work accepted after Stop")
	}
}

func TestP65ParentCancelAndNilReceiver(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	tasks := New(parent)
	var ran atomic.Bool
	started := make(chan struct{})
	done := make(chan bool, 1)
	go func() { done <- tasks.Do(func(ctx context.Context) { close(started); <-ctx.Done(); ran.Store(true) }) }()
	<-started
	cancel()
	if !<-done || !ran.Load() {
		t.Fatal("Do did not observe parent cancellation")
	}
	tasks.Stop()
	var nilTasks *Tasks
	nilTasks.Cancel()
	nilTasks.Stop()
	if nilTasks.Go(func(context.Context) {}) || nilTasks.Do(func(context.Context) {}) {
		t.Fatal("nil receiver admitted work")
	}
}
