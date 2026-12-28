package localapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// Only invalidations cross the stream. Clients read authoritative snapshots
// through the existing local endpoints, including after every reconnect.
type runtimeEvents struct {
	mu                  sync.Mutex
	mode, metrics, done chan struct{}
	subscribers         int
	monitoring          bool
}

func (e *runtimeEvents) close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.done == nil {
		e.done = make(chan struct{})
	}
	select {
	case <-e.done:
	default:
		close(e.done)
	}
}

func (e *runtimeEvents) signalMode() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.mode != nil {
		close(e.mode)
		e.mode = make(chan struct{})
	}
}

func (s *Server) streamRuntime(w http.ResponseWriter, r *http.Request) {
	e := &s.events
	e.mu.Lock()
	if e.done == nil {
		e.done = make(chan struct{})
	}
	if e.mode == nil {
		e.mode = make(chan struct{})
		e.metrics = make(chan struct{})
	}
	done, mode, metrics := e.done, e.mode, e.metrics
	select {
	case <-done:
		e.mu.Unlock()
		http.Error(w, "draining", 503)
		return
	default:
	}
	e.subscribers++
	if !e.monitoring {
		e.monitoring = true
		go s.monitorRuntime(done)
	}
	e.mu.Unlock()
	defer func() { e.mu.Lock(); e.subscribers--; e.mu.Unlock() }()

	changed, _ := s.runtimeReads.watch()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	rc := http.NewResponseController(w)
	heartbeat := time.NewTicker(10 * time.Second)
	defer heartbeat.Stop()
	kind := "snapshot"
	for {
		_ = rc.SetWriteDeadline(time.Now().Add(3 * time.Second))
		var err error
		if kind == "" {
			_, err = fmt.Fprint(w, "data: {\"kind\":\"heartbeat\"}\n\n")
		} else {
			_, err = fmt.Fprintf(w, "data: {\"kind\":\"%s\"}\n\n", kind)
		}
		if err != nil || rc.Flush() != nil {
			return
		}
		_ = rc.SetWriteDeadline(time.Time{})
		select {
		case <-done:
			return
		case <-r.Context().Done():
			return
		case <-heartbeat.C:
			kind = ""
		case <-changed:
			changed, _ = s.runtimeReads.watch()
			kind = "runtime"
		case <-mode:
			e.mu.Lock()
			mode = e.mode
			e.mu.Unlock()
			kind = "mode"
		case <-metrics:
			e.mu.Lock()
			metrics = e.metrics
			e.mu.Unlock()
			kind = "metrics"
		}
	}
}

// External tunnel/DNS processes can change without a local API mutation.
// Compare only state fields, never send command output or credentials to SSE.
type runtimeSample struct{ state, metrics string }

func (s *Server) sampleRuntime() runtimeSample {
	node, _ := s.opsJSON([]string{"node-status", "--json"})
	out, _ := s.readOps([]string{"proxy", "dns-hook", "status"})
	envelope, _ := out.(map[string]any)
	stdout, _ := envelope["stdout"].(string)
	hook := parseDesktopHookStatus(stdout)
	probe, _ := hook["exit_probe"].(map[string]any)
	if s.ExitProbe != nil {
		if p := s.ExitProbe(); p != nil {
			probe = p
		}
	}
	// Exclude per-probe timestamps: only changes to the links themselves
	// should invalidate the node snapshot.
	var links []any
	peers, _ := node["peers"].([]any)
	for _, raw := range peers {
		peer, _ := raw.(map[string]any)
		links = append(links, peer["node_id"], peer["routed"], peer["link"], peer["connection_status"], peer["transport"])
	}
	var user, tenant string
	cred := s.activeCloudCredential()
	if cred != nil {
		user, tenant = cred.UserID, cred.TenantID
	}
	state, _ := json.Marshal([]any{
		node["state"], node["driver"], node["process_up"], node["tun_up"], node["routes_ok"],
		node["overlay_ip"], node["node_id"], node["active_node_id"], node["config_mismatch"],
		node["peers_total"], node["peers_routed"], links, hook["state"], hook["active"], hook["wanted"],
		hook["domains"], probe["node_id"], probe["monitoring"], probe["reachable"], cred != nil, user, tenant,
	})
	metrics, _ := json.Marshal([]any{
		node["rx_bytes"], node["tx_bytes"], node["uptime_sec"], probe["rtt_ms"],
	})
	return runtimeSample{string(state), string(metrics)}
}

func (s *Server) monitorRuntime(done <-chan struct{}) {
	e := &s.events
	prev := s.sampleRuntime()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
		}
		e.mu.Lock()
		if e.subscribers == 0 {
			e.monitoring = false
			e.mu.Unlock()
			return
		}
		e.mu.Unlock()
		next := s.sampleRuntime()
		if next.state != prev.state {
			s.runtimeReads.invalidate()
		} else if next.metrics != prev.metrics {
			e.mu.Lock()
			close(e.metrics)
			e.metrics = make(chan struct{})
			e.mu.Unlock()
		}
		prev = next
	}
}
