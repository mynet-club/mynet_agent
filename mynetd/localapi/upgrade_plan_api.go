package localapi

import "net/http"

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
	res, err := s.UpgradePlan(channel, product)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"success": false, "error": "could not build upgrade plan"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": res})
}
