package localapi

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type runtimeReads struct {
	mu       sync.Mutex
	revision uint64
	changed  chan struct{}
	flights  map[string]*runtimeFlight
}
type runtimeFlight struct {
	done chan struct{}
	out  any
	err  error
}

// Share only immutable CLI envelopes. Each caller decodes its own status map.
func (s *Server) readOps(argv []string) (any, error) {
	run := s.Ops
	if run == nil {
		run = defaultExecMynet
	}
	key := strings.Join(argv, " ")
	switch key {
	case "config identity --json", "node-status --json", "node-status --json --activity", "proxy dns-hook status", "proxy exits --json":
	default:
		return run(argv)
	}
	c := &s.runtimeReads
	c.mu.Lock()
	if f := c.flights[key]; f != nil {
		c.mu.Unlock()
		<-f.done
		return f.out, f.err
	}
	if c.flights == nil {
		c.flights = make(map[string]*runtimeFlight)
	}
	f := &runtimeFlight{done: make(chan struct{})}
	c.flights[key] = f
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		if c.flights[key] == f {
			delete(c.flights, key)
		}
		close(f.done)
		c.mu.Unlock()
	}()
	f.out, f.err = run(argv)
	return f.out, f.err
}

func (c *runtimeReads) invalidate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.flights = nil
	c.revision++
	if c.changed != nil {
		close(c.changed)
		c.changed = nil
	}
}

func (c *runtimeReads) watch() (<-chan struct{}, uint64) {
	c.mu.Lock()
	if c.changed == nil {
		c.changed = make(chan struct{})
	}
	defer c.mu.Unlock()
	return c.changed, c.revision
}

func (s *Server) runtimeRevision(w http.ResponseWriter, r *http.Request) {
	c := &s.runtimeReads
	changed, rev := c.watch()
	if r.URL.Query().Get("since") == strconv.FormatUint(rev, 10) {
		timer := time.NewTimer(15 * time.Second)
		defer timer.Stop()
		select {
		case <-r.Context().Done():
			return
		case <-changed:
			c.mu.Lock()
			rev = c.revision
			c.mu.Unlock()
		case <-timer.C:
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"success": true, "data": rev})
}
