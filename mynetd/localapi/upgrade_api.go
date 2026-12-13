package localapi

import (
	"encoding/json"
	"net/http"
)

// UpgradeStatusResponse /api/v1/upgrade/status 返回结构（由组合根注入，localapi 不反向 import mynet）。
type UpgradeStatusResponse struct {
	Enabled            bool              `json:"enabled"`
	Channel            string            `json:"channel"`
	Mode               string            `json:"mode"`
	CheckIntervalHours int               `json:"check_interval_hours"`
	MaintenanceWindow  string            `json:"maintenance_window"`
	PinnedVersion      string            `json:"pinned_version,omitempty"`
	RequireSignature   bool              `json:"require_signature"`
	CurrentVersion     string            `json:"current_version"`
	AvailableVersion   string            `json:"available_version,omitempty"`
	LastCheckAt        int64             `json:"last_check_at"`
	LastResult         string            `json:"last_result"`
	LastError          string            `json:"last_error,omitempty"`
	PendingRollback    bool              `json:"pending_rollback"`
	Components         map[string]string `json:"components,omitempty"`
}

// UpgradeConfigPatch /api/v1/upgrade/config 写请求。
type UpgradeConfigPatch struct {
	Enabled            *bool   `json:"enabled,omitempty"`
	Channel            *string `json:"channel,omitempty"`
	Mode               *string `json:"mode,omitempty"`
	CheckIntervalHours *int    `json:"check_interval_hours,omitempty"`
	MaintenanceWindow  *string `json:"maintenance_window,omitempty"`
	PinnedVersion      *string `json:"pinned_version,omitempty"`
}

// UpgradeRunRequest /api/v1/upgrade/run 写请求。
type UpgradeRunRequest struct {
	Channel   string `json:"channel,omitempty"`
	Component string `json:"component,omitempty"`
}

func (s *Server) registerUpgradeRoutes() {
	s.mux.HandleFunc("/api/v1/upgrade/status", getOnly(s.handleUpgradeStatus))
	s.mux.HandleFunc("/api/v1/upgrade/check", s.withConfigMutation(s.handleUpgradeCheck))
	s.mux.HandleFunc("/api/v1/upgrade/config", s.withConfigMutation(s.handleUpgradeConfig))
	s.mux.HandleFunc("/api/v1/upgrade/run", s.withConfigMutation(s.handleUpgradeRun))
}

func (s *Server) handleUpgradeStatus(w http.ResponseWriter, r *http.Request) {
	if s.UpgradeStatus == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{
			"success": false,
			"error":   "upgrade manager not configured",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"data":    s.UpgradeStatus(),
	})
}

func (s *Server) handleUpgradeCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "error": "method not allowed"})
		return
	}
	check := s.UpgradeCheck
	if r.URL.Query().Get("component") == "agent" {
		check = s.UpgradeCheckAgent
	}
	if check == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"success": false, "error": "upgrade check not configured"})
		return
	}
	res, err := check()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"success": false, "error": err.Error(), "data": res})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": res})
}

func (s *Server) handleUpgradeConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "error": "method not allowed"})
		return
	}
	if s.UpgradeConfigure == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"success": false, "error": "upgrade config not configured"})
		return
	}
	var patch UpgradeConfigPatch
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": "invalid json: " + err.Error()})
		return
	}
	res, err := s.UpgradeConfigure(patch)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": res})
}

func (s *Server) handleUpgradeRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "error": "method not allowed"})
		return
	}
	if s.UpgradeRun == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"success": false, "error": "upgrade runner not configured"})
		return
	}
	var req UpgradeRunRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": "invalid json: " + err.Error()})
			return
		}
	}
	res, err := s.UpgradeRun(req.Channel, req.Component)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error(), "data": res})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": res})
}
