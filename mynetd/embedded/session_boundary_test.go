package embedded

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestWithSessionRejectsInactiveRuntime(t *testing.T) {
	var runtime Runtime
	err := runtime.WithSession(func(context.Context) error { return nil })
	if !errors.Is(err, ErrInactive) {
		t.Fatalf("inactive runtime accepted session work: %v", err)
	}
}

func TestWithSessionIsCanceledAndJoinedByChange(t *testing.T) {
	testHome(t, "node-a", "tenant-a")
	var runtime Runtime
	if err := runtime.Start(Config{Apply: func() error { return nil }}); err != nil {
		t.Fatal(err)
	}
	defer runtime.Stop()

	entered := make(chan context.Context, 1)
	callbackErr := make(chan error, 1)
	finished := make(chan error, 1)
	go func() {
		finished <- runtime.WithSession(func(ctx context.Context) error {
			entered <- ctx
			<-ctx.Done()
			callbackErr <- ctx.Err()
			return ctx.Err()
		})
	}()
	var oldCtx context.Context
	select {
	case oldCtx = <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("WithSession callback did not start")
	}

	changed := make(chan error, 1)
	go func() { changed <- runtime.Change(func() error { return nil }) }()
	select {
	case <-oldCtx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Change did not cancel the old session context")
	}
	select {
	case err := <-finished:
		if !errors.Is(err, ErrInactive) {
			t.Fatalf("retired session result was not discarded: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("old session work did not finish")
	}
	if err := <-callbackErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("callback context was not canceled: %v", err)
	}
	select {
	case err := <-changed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Change did not join old session work")
	}
	select {
	case <-oldCtx.Done():
	default:
		t.Fatal("old request context became active again after Change")
	}
}

func TestWithSessionIsCanceledAndJoinedByStop(t *testing.T) {
	testHome(t, "node-a", "tenant-a")
	var runtime Runtime
	if err := runtime.Start(Config{Apply: func() error { return nil }}); err != nil {
		t.Fatal(err)
	}

	entered := make(chan struct{})
	callbackErr := make(chan error, 1)
	finished := make(chan error, 1)
	go func() {
		finished <- runtime.WithSession(func(ctx context.Context) error {
			close(entered)
			<-ctx.Done()
			callbackErr <- ctx.Err()
			return ctx.Err()
		})
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("WithSession callback did not start")
	}
	stopped := make(chan struct{})
	go func() { runtime.Stop(); close(stopped) }()
	select {
	case err := <-finished:
		if !errors.Is(err, ErrInactive) {
			t.Fatalf("stopped session result was not discarded: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not cancel session work")
	}
	if err := <-callbackErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("callback context was not canceled: %v", err)
	}
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not join session work")
	}
	if err := runtime.WithSession(func(context.Context) error { return nil }); !errors.Is(err, ErrInactive) {
		t.Fatalf("stopped runtime accepted stale session work: %v", err)
	}
}
