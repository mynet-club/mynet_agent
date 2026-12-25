package localapi

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestRuntimeRevisionAfterMutation(t *testing.T) {
	s := NewServer(Config{})
	done := make(chan struct{})
	w := httptest.NewRecorder()
	go func() {
		defer close(done)
		s.runtimeRevision(w, httptest.NewRequest("GET", "/api/v1/runtime/revision?since=0", nil))
	}()
	h := s.withConfigMutation(func(http.ResponseWriter, *http.Request) {})
	h(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	h(httptest.NewRecorder(), httptest.NewRequest("PUT", "/", nil))
	select {
	case <-done:
		if w.Code != 200 || s.runtimeReads.revision != 1 {
			t.Fatal(w.Body.String())
		}
	case <-time.After(time.Second):
		t.Fatal("revision did not wake")
	}
}

func TestRuntimeReadsAcrossMutation(t *testing.T) {
	s := NewServer(Config{})
	var calls atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	s.Ops = func([]string) (any, error) {
		n := calls.Add(1)
		if n == 1 {
			close(entered)
			<-release
		}
		return n, nil
	}
	read := func() any { v, _ := s.readOps([]string{"node-status", "--json"}); return v }
	done := make(chan any, 2)
	go func() { done <- read() }()
	<-entered
	go func() { done <- read() }()
	select {
	case <-done:
		t.Fatal("concurrent CLI was not merged")
	case <-time.After(30 * time.Millisecond):
	}
	s.runtimeReads.invalidate()
	if read() != int32(2) {
		t.Fatal("reused pre-mutation result")
	}
	close(release)
	if <-done != int32(1) || <-done != int32(1) {
		t.Fatal("unexpected snapshot")
	}
}
