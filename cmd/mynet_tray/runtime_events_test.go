package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/mynetd/localapi"
)

func TestReadEventsFramesAndOrigin(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/runtime/events" || r.Header.Get("Origin") != "http://"+r.Host || r.Header.Get("Accept") != "text/event-stream" {
			t.Error("missing local SSE headers")
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"kind\":\"snapshot\"}\n\n: keepalive\n\ndata: bad\n\ndata: {\"kind\":\"mode\"}\n\ndata: {\"kind\":\"runtime\"}\n\n"))
	}))
	defer srv.Close()
	app := NewApp(uiModeTestProber{}, strings.TrimPrefix(srv.URL, "http://"))
	var got []string
	app.readEvents(context.Background(), func(kind string) { got = append(got, kind) })
	if !reflect.DeepEqual(got, []string{"snapshot", "mode", "runtime"}) {
		t.Fatalf("events %v", got)
	}
}

func TestRefreshWorkerKeepsLastChange(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	wake := refreshWorker(ctx, func() { entered <- struct{}{}; <-release })
	wake()
	<-entered
	wake()
	wake()
	close(release)
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("lost trailing refresh")
	}
}

// Exercise the production HTTP middleware, SSE framing and both directions
// without starting a native menu, tunnel, or cloud session.
func TestLiteAndLocalAPISynchronize(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	t.Setenv("MYNET_DATA_HOME", "")
	t.Setenv("MYNET_CONFIG_HOME", "")
	api := localapi.NewServer(localapi.Config{Listen: "127.0.0.1:0"})
	api.Ops = func([]string) (any, error) { return map[string]any{"stdout": "{}"}, nil }
	if err := api.Start(); err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	app := NewApp(uiModeTestProber{}, api.Addr())
	app.renderFn = func() {}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	events := make(chan string, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		app.readEvents(ctx, func(kind string) {
			if kind == "snapshot" || kind == "mode" {
				app.syncUIMode()
			}
			events <- kind
		})
	}()
	expect := func(want string) {
		t.Helper()
		select {
		case kind := <-events:
			if kind != want {
				t.Fatalf("got %s, want %s", kind, want)
			}
		case <-ctx.Done():
			t.Fatalf("timed out waiting for %s", want)
		}
	}
	expect("snapshot")
	if code, _, err := app.putJSON(uiModePath, map[string]any{"mode": "expert", "source": "gui"}); err != nil || code != 200 {
		t.Fatalf("GUI write: %d %v", code, err)
	}
	expect("mode")
	if app.currentUIMode() != uiModeExpert {
		t.Fatal("missed expert transition")
	}
	app.toggleUIMode()
	expect("mode")
	if app.currentUIMode() != uiModeLite {
		t.Fatal("missed lite transition")
	}
	if !api.TryRunExclusive(func() error { return nil }) {
		t.Fatal("mutation refused")
	}
	expect("runtime")
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("stream leaked")
	}
}
