package localapi

import (
	"net/http"
	"sync"
	"time"
)

// rpcd runs its LuCI bridge synchronously. Let a slow WAN check run outside
// that request so navigation and status calls continue to work. Only the
// default read-only preview is shared. Execution always rebuilds its plan.
type upgradePlanPreview struct {
	mu       sync.Mutex
	inFlight bool
	revision uint64
	until    time.Time
	value    any
	err      error
}

func (s *Server) previewDefaultPlan() (any, error) {
	p := &s.planPreview
	p.mu.Lock()
	defer p.mu.Unlock()
	rev := s.bindingRevision.Load()
	if p.revision == rev && time.Now().Before(p.until) {
		return p.value, p.err
	}
	if !p.inFlight {
		p.inFlight = true
		go func() {
			v, err := s.UpgradePlan("", "")
			p.mu.Lock()
			defer p.mu.Unlock()
			p.value, p.err, p.revision = v, err, rev
			p.until = time.Now().Add(5 * time.Second)
			p.inFlight = false
		}()
	}
	return map[string]bool{"checking": true}, nil
}

func (s *Server) handleUpgradePlan(w http.ResponseWriter, r *http.Request) {
	if s.UpgradePlan == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"success": false, "error": "upgrade plan not configured"})
		return
	}
	q := r.URL.Query()
	channel, product := q.Get("channel"), q.Get("package")
	if len(q["channel"]) > 1 || len(q["package"]) > 1 || (channel != "" && channel != "stable" && channel != "beta" && channel != "dev") {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": "invalid upgrade plan query"})
		return
	}
	var res any
	var err error
	if q.Get("background") == "1" && channel == "" && product == "" {
		res, err = s.previewDefaultPlan()
	} else {
		res, err = s.UpgradePlan(channel, product)
	}
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"success": false, "error": "could not build upgrade plan"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": res})
}
