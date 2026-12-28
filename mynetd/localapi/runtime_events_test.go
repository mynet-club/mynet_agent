package localapi

import (
	"bufio"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestRuntimeEventsBroadcastReconnectAndDrain(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	t.Setenv("MYNET_DATA_HOME", "")
	t.Setenv("MYNET_CONFIG_HOME", "")
	s := NewServer(Config{Listen: "127.0.0.1:0"})
	s.Ops = func([]string) (any, error) { return map[string]any{"stdout": "{}"}, nil }
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	base := "http://" + s.Addr()
	client := &http.Client{Timeout: 5 * time.Second}
	expect := func(r *bufio.Reader, kind string) {
		t.Helper()
		line, err := r.ReadString('\n')
		if err != nil || line != "data: {\"kind\":\""+kind+"\"}\n" {
			t.Fatalf("want %s, got %q %v", kind, line, err)
		}
		if sep, _ := r.ReadString('\n'); sep != "\n" {
			t.Fatal("missing event separator")
		}
	}
	open := func() (*http.Response, *bufio.Reader) {
		res, err := client.Get(base + "/api/v1/runtime/events")
		if err != nil {
			t.Fatal(err)
		}
		if res.Header.Get("Content-Type") != "text/event-stream" {
			t.Fatal(res.Status)
		}
		rd := bufio.NewReader(res.Body)
		expect(rd, "snapshot")
		return res, rd
	}
	a, first := open()
	b, second := open()
	defer b.Body.Close()
	res, err := client.Post(base+"/api/v1/ui/mode", "application/json", strings.NewReader(`{"mode":"expert","source":"private-string"}`))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	expect(first, "mode")
	expect(second, "mode")
	a.Body.Close()
	s.runtimeReads.invalidate()
	expect(second, "runtime")
	c, third := open()
	defer c.Body.Close()
	s.runtimeReads.invalidate()
	expect(third, "runtime")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := s.Drain(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeSampleDistinguishesLinksExitAndTraffic(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	t.Setenv("MYNET_DATA_HOME", "")
	t.Setenv("MYNET_CONFIG_HOME", "")
	s := NewServer(Config{})
	node := `{"peers":[{"node_id":"2","link":"direct","observed_at":1}],"rx_bytes":10}`
	exit := "2"
	s.Ops = func(argv []string) (any, error) {
		stdout := ""
		if argv[0] == "node-status" {
			stdout = node
		}
		return map[string]any{"stdout": stdout}, nil
	}
	s.ExitProbe = func() map[string]any { return map[string]any{"node_id": exit, "reachable": true, "monitoring": true} }
	first := s.sampleRuntime()
	node = strings.Replace(node, "observed_at\":1", "observed_at\":2", 1)
	if s.sampleRuntime() != first {
		t.Fatal("timestamp alone triggered refresh")
	}
	node = strings.Replace(node, "10", "11", 1)
	traffic := s.sampleRuntime()
	if first.state != traffic.state || first.metrics == traffic.metrics {
		t.Fatal("traffic must not invalidate login and settings")
	}
	node = strings.Replace(node, "direct", "relay", 1)
	relay := s.sampleRuntime()
	if relay.state == traffic.state {
		t.Fatal("missed direct to relay")
	}
	exit = "3"
	if s.sampleRuntime().state == relay.state {
		t.Fatal("missed exit switch")
	}
}
