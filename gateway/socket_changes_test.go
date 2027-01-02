package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
)

func TestSharedSocketChangeFeed(t *testing.T) {
	var calls atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if r.URL.Path != socketPath || r.Header.Get(hopKey) != "test" || r.Header.Get(NodeIDHeader) != "" {
			t.Error("untrusted request or per-node poll")
		}
		var scopes []string
		if json.Unmarshal([]byte(r.URL.Query().Get("scopes")), &scopes) != nil || len(scopes) != 2 {
			t.Error("expected two groups")
		}
		if n == 2 {
			http.Error(w, "offline", 503)
			return
		}
		if r.URL.Query().Get("since") != "0" {
			t.Error("missed initial cursor")
		}
		json.NewEncoder(w).Encode(map[string]any{"head": 2, "nodes": []nodeChange{{"17", 1}, {"18", 1}}, "policies": map[string]string{"1::": "ok", "2::": "revoked"}})
	}))
	defer backend.Close()
	s := NewServer(backend.URL, "")
	s.EntrySecret = "test"
	s.socketChanges.running = true // drive ticks synchronously
	var conns []*Conn
	for i := 0; i < 10000; i++ {
		scope := "1::"
		if i == 9 {
			scope = "2::"
		}
		l := socketLease{scope: scope, policy: "ok"}
		if i == 18 {
			l.revision = 1
		} // reconnected after invalidation, before next gateway tick
		c := &Conn{NodeID: strconv.Itoa(i), done: make(chan struct{})}
		conns = append(conns, c)
		s.trackSocket(c, l)
	}
	s.refreshSockets()
	if calls.Load() != 1 {
		t.Fatal("expected one shared update")
	}
	for _, c := range conns {
		select {
		case <-c.done:
			if c.NodeID != "17" && c.NodeID != "9" {
				t.Fatal("unrelated socket closed")
			}
		default:
			if c.NodeID == "17" || c.NodeID == "9" || s.socketChanges.groups[socketGroupKey{"1::", "ok"}].revision != 2 {
				t.Fatal("missed invalidation")
			}
		}
	}
	s.refreshSockets()
	for _, c := range conns {
		select {
		case <-c.done:
		default:
			t.Fatal("stale lease survived unavailable backend")
		}
	}
}
