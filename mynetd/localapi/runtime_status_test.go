package localapi

import (
	"errors"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRuntimeInProcessSnapshots(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	t.Setenv("MYNET_DATA_HOME", "")
	t.Setenv("MYNET_CONFIG_HOME", "")
	s := NewServer(Config{})
	s.Ops = func(argv []string) (any, error) { t.Fatalf("unexpected executor: %q", argv); return nil, nil }
	var nodes, activity, hooks int
	s.NodeStatusJSON = func(a bool) ([]byte, error) {
		if a {
			activity++
			return []byte(`{"counters":{}}`), nil
		}
		nodes++
		return []byte(`{"state":"RUNNING","rx_bytes":12}`), nil
	}
	s.DNSHookStatusText = func() ([]byte, error) {
		hooks++
		return []byte("dns-hook: pid=0 alive=false wanted=false state=disabled active=false\n"), nil
	}
	s.sampleRuntime()
	for _, path := range []string{"/api/v1/node-status", "/api/v1/node-status?activity=1"} {
		w := httptest.NewRecorder()
		s.handleNodeStatus(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 {
			t.Fatal(w.Body.String())
		}
	}
	s.sampleRuntime()
	if nodes != 1 || activity != 1 || hooks != 1 {
		t.Fatalf("snapshot calls: %d %d %d", nodes, activity, hooks)
	}
	s.runtimeReads.flights["node-status --json"].expires = time.Now().Add(-time.Second)
	s.sampleRuntime()
	if nodes != 2 || hooks != 1 {
		t.Fatal("expiry should be per snapshot")
	}
	s.runtimeReads.invalidate()
	s.sampleRuntime()
	if nodes != 3 || hooks != 2 {
		t.Fatal("stale snapshot after mutation")
	}
}

func TestRuntimeStatusFailureAndDispatch(t *testing.T) {
	s := NewServer(Config{})
	calls := 0
	s.NodeStatusJSON = func(bool) ([]byte, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("probe failed")
		}
		return []byte("{}"), nil
	}
	ops := 0
	s.Ops = func([]string) (any, error) { ops++; return nil, nil }
	argv := []string{"node-status", "--json"}
	if _, err := s.readOps(argv); err == nil {
		t.Fatal("lost error")
	}
	if _, err := s.readOps(argv); err != nil || calls != 2 {
		t.Fatal("error cached")
	}
	for _, args := range [][]string{{"node-status --json"}, {"node-status", "--json", "--unknown"}, {"proxy", "dns-hook", "start"}} {
		s.readOps(args)
	}
	if ops != 3 || calls != 2 {
		t.Fatal("incorrect command dispatch")
	}
}

func TestRuntimeStatusDiscardInvalidatedFlight(t *testing.T) {
	s := NewServer(Config{})
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	n := 0
	s.NodeStatusJSON = func(bool) ([]byte, error) {
		n++
		if n == 1 {
			close(entered)
			<-release
			return []byte(`{"state":"old"}`), nil
		}
		return []byte(`{"state":"new"}`), nil
	}
	read := func() string { v, _ := s.opsJSON([]string{"node-status", "--json"}); return v["state"].(string) }
	go func() { defer close(done); read() }()
	<-entered
	s.runtimeReads.invalidate()
	if read() != "new" {
		t.Fatal("stale result")
	}
	close(release)
	<-done
	if read() != "new" || n != 2 {
		t.Fatal("old flight replaced new snapshot")
	}
}
