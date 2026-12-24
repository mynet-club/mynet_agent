package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestP65BackClientRejectsResponseAfterScopeInvalidation(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-release
		_, _ = w.Write([]byte(`{"stale":true}`))
	}))
	defer srv.Close()
	ident, err := loadNodeIdentity(writeConf(t, validConf()))
	if err != nil {
		t.Fatal(err)
	}
	var active atomic.Bool
	active.Store(true)
	bc := &backClient{relayBase: srv.URL + "/v1/relay", id: ident, hc: srv.Client(), currentScope: active.Load}
	type result struct {
		code int
		body []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, body, err := bc.do(context.Background(), http.MethodGet, "/api/v1/node/status", nil)
		done <- result{code, body, err}
	}()
	<-entered
	active.Store(false)
	close(release)
	got := <-done
	if got.err == nil || got.code != 0 || len(got.body) != 0 {
		t.Fatalf("late response accepted: code=%d body=%q err=%v", got.code, got.body, got.err)
	}
}
