package gateway

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/gateway/probecoord"
	"github.com/mynet-club/mynet_agent/shared/probe"
)

func (s *Server) probeResponse(resp *http.Response) error {
	h := resp.Header
	scope := strings.Split(h.Get("X-MyNet-Probe-Scope"), "/")
	demand := h.Get("X-MyNet-Probe-Demand")
	h.Del("X-MyNet-Probe-Demand")
	h.Del(probe.Header)
	h.Del(probe.TargetHeader)
	h.Del("X-MyNet-Probe-Scope")
	h.Del("X-MyNet-Probe-Pair")
	h.Del("X-MyNet-Probe-Observation")
	const backendSync = "X-MyNet-Probe-Sync"
	capable := h.Get(backendSync) == "1" && s.AutoProbe
	h.Del(backendSync)
	h.Del(probe.SyncHeader)
	syncOnly := resp.Request.URL.Path == probe.SyncPath
	if resp.Request.Method != "POST" || (!syncOnly && resp.Request.URL.Path != "/api/v1/node/heartbeat") || resp.StatusCode/100 != 2 || len(scope) != 3 {
		return nil
	}
	tenant, e1 := strconv.ParseUint(scope[0], 10, 64)
	network, e2 := strconv.ParseUint(scope[1], 10, 64)
	node, e3 := strconv.ParseUint(h.Get(VerifiedHeader), 10, 64)
	if e1 != nil || e2 != nil || e3 != nil || tenant == 0 || node == 0 || ((syncOnly && scope[2] != "sync") || (!syncOnly && scope[2] != "up" && scope[2] != "down")) {
		return nil
	}
	k := probecoord.Key{Tenant: tenant, Network: network, Node: node}
	if syncOnly {
		now := time.Now()
		if !capable || !s.ProbeOnline(k, now) || !s.scheduler.Sync(k, demand, now) {
			return nil
		}
		h.Set(probe.SyncHeader, "1")
		if policy := s.nodePolicy(k, now); policy != "" {
			h.Set(probe.Header, policy)
		}
		return nil
	}
	s.reg.mu.RLock()
	if c := s.reg.conns[strconv.FormatUint(node, 10)]; c != nil {
		c.probeHints.Store(capable && scope[2] == "up" && resp.Request.Header.Get(probe.SyncHeader) == "1")
	}
	s.reg.mu.RUnlock()
	if capable && scope[2] == "up" {
		h.Set(probe.SyncHeader, "1")
	}
	// Never silently send UDP to a customer's HTTPS reverse proxy.
	e, _ := resp.Request.Context().Value(entryKey{}).(entry)
	sample := s.SampleUDP && (probe.ValidTarget(s.ProbeHost) || (s.ProbeHost == "" && e.external == ""))
	if sample && s.AutoProbe && s.scheduler.RequireNAT && scope[2] == "up" {
		h.Set("X-MyNet-Probe-Observation", "v1 "+s.Probes.Receipt(k, time.Now()))
	}
	ticket := s.Probes.Beat(k, scope[2] == "up", sample, time.Now())
	if s.AutoProbe {
		if scope[2] != "up" {
			demand = ""
		}
		s.scheduler.Report(k, demand, time.Now())
	}
	if policy := s.nodePolicy(k, time.Now()); policy != "" {
		h.Set(probe.Header, policy)
	}
	if ticket != "" {
		if s.ProbeHost != "" {
			h.Set(probe.TargetHeader, s.ProbeHost)
		}
		h.Set("X-MyNet-Probe-Pair", ticket)
	}
	return nil
}

// ProbeOnline is a necessary condition for future index scheduling, never peer authorization.
// Both nodes must still be authorized by the control plane.
func (s *Server) ProbeOnline(k probecoord.Key, now time.Time) bool {
	state, ok := s.Probes.Lookup(k, now)
	return ok && state.Up && s.reg.IsVerified(strconv.FormatUint(k.Node, 10))
}
