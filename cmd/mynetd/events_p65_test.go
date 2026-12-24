package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestP65TasksStopRejectsLateEventAndCatchUpCancel(t *testing.T) {
	d := &eventDispatcher{logf: func(string, ...any) {}}
	tasks := d.tasks()
	var syncCalls, execCalls atomic.Int32
	d.setBundleSyncer(func(ctx context.Context) (string, error) { syncCalls.Add(1); <-ctx.Done(); return "", ctx.Err() })
	d.exec = func([]string) (string, string, error) { execCalls.Add(1); return "", "", nil }
	started := make(chan struct{})
	if !tasks.Go(func(ctx context.Context) { close(started); d.catchUpContext(ctx) }) {
		t.Fatal("task rejected")
	}
	<-started
	tasks.Stop()
	if d.tasks().Go(func(context.Context) { t.Error("late task ran") }) {
		t.Fatal("late task accepted")
	}
	before := syncCalls.Load()
	d.catchUpContext(tasks.Context())
	d.Handle("route_changed", nil)
	if syncCalls.Load() != before {
		t.Fatal("catchUp called sync after cancellation")
	}
	if execCalls.Load() != 0 {
		t.Fatalf("late event executed %d commands", execCalls.Load())
	}
}

func TestP65CatchUpHTTPRequestCanceled(t *testing.T) {
	entered, canceled := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(entered); <-r.Context().Done(); close(canceled) }))
	defer srv.Close()
	d := &eventDispatcher{logf: func(string, ...any) {}}
	d.setBundleSyncer(func(ctx context.Context) (string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		if err != nil {
			return "", err
		}
		_, err = http.DefaultClient.Do(req)
		return "", err
	})
	tasks := d.tasks()
	if !tasks.Go(func(ctx context.Context) { d.catchUpContext(ctx) }) {
		t.Fatal("task rejected")
	}
	<-entered
	tasks.Stop()
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("HTTP handler did not observe dispatcher Stop")
	}
}

func TestP65CatchUp304RecoversFailedLifecycle(t *testing.T) {
	for _, failOp := range []string{"reload", "route"} {
		t.Run(failOp, func(t *testing.T) {
			d := &eventDispatcher{logf: func(string, ...any) {}}
			var syncCalls atomic.Int32
			var failed atomic.Bool
			d.setBundleSyncer(func(context.Context) (string, error) {
				if syncCalls.Add(1) == 1 {
					return bundleStatusUpdated, nil
				}
				return "unchanged", nil
			})
			firstDone := make(chan struct{})
			recovered := make(chan struct{})
			d.exec = func(argv []string) (string, string, error) {
				joined := strings.Join(argv, " ")
				matches := failOp == "reload" && strings.Contains(joined, "service reload") || failOp == "route" && strings.Contains(joined, "apply --auto")
				if matches && failed.CompareAndSwap(false, true) {
					close(firstDone)
					return "", "fixture " + failOp + " failure", context.DeadlineExceeded
				}
				if matches && failed.Load() {
					close(recovered)
				}
				return "", "", nil
			}
			d.Handle("bundle_changed", nil)
			select {
			case <-firstDone:
			case <-time.After(time.Second):
				t.Fatal("first lifecycle failure not reached")
			}
			deadline := time.After(time.Second)
			for d.inFlight.Load() || !d.projectionFailed.Load() {
				select {
				case <-deadline:
					t.Fatal("failed lifecycle state was not published")
				case <-time.After(time.Millisecond):
				}
			}
			d.catchUpContext(d.tasks().Context())
			select {
			case <-recovered:
			case <-time.After(time.Second):
				t.Fatal("catch-up did not recover lifecycle")
			}
			d.tasks().Stop()
			if syncCalls.Load() != 2 {
				t.Fatalf("sync calls=%d", syncCalls.Load())
			}
		})
	}
}

func TestP65DeferredReloadIsCanceledByTasksStop(t *testing.T) {
	d := &eventDispatcher{tryConfigExclusive: func(func() error) bool { return false }}
	var calls atomic.Int32
	d.exec = func([]string) (string, string, error) { calls.Add(1); return "", "", nil }
	d.projectionFailed.Store(true)
	d.scheduleDeferredReload()
	d.tasks().Stop()
	if calls.Load() != 0 {
		t.Fatalf("deferred work ran after Stop: calls=%d", calls.Load())
	}
	if d.deferredReloadArmed.Load() {
		t.Fatal("deferred reload remained armed after cancellation")
	}
}
