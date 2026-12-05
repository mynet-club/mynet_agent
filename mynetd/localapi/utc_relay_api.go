package localapi

import (
	"encoding/json"
	"io"
	"net/http"
)

// UTCRelayLocalStatus describes the local personal UTC Data Relay (utc-edge)
// managed by mynetd — strictly isolated from Proxy Exit.
type UTCRelayLocalStatus struct {
	Enabled          bool   `json:"enabled"`
	Configured       bool   `json:"configured"`
	Running          bool   `json:"running"`
	EdgeID           uint64 `json:"edge_id,omitempty"`
	ConfigPath       string `json:"config_path,omitempty"`
	ListenPort       uint16 `json:"listen_port"`
	BandwidthMbps    uint32 `json:"bandwidth_mbps"`
	MaxPairs         uint32 `json:"max_pairs"`
	DetectedIPv6     string `json:"detected_ipv6,omitempty"`
	DetectedIPv4     string `json:"detected_ipv4,omitempty"`
	IPv4ExternalPort uint16 `json:"ipv4_external_port,omitempty"`
	CurrentEndpoint  string `json:"current_endpoint,omitempty"`
	SPKISha256       string `json:"spki_sha256,omitempty"`
	OpenWrtFWManaged bool   `json:"openwrt_fw_managed"`
	LastEndpointSync string `json:"last_endpoint_sync,omitempty"`
	LastError        string `json:"last_error,omitempty"`
}

// UTCRelayConfigRequest updates local utc-edge personal relay parameters.
type UTCRelayConfigRequest struct {
	EdgeID           uint64 `json:"edge_id,omitempty"`
	CoreEndpoint     string `json:"core_endpoint,omitempty"`
	ListenPort       uint16 `json:"listen_port,omitempty"`
	BandwidthMbps    uint32 `json:"bandwidth_mbps,omitempty"`
	MaxPairs         uint32 `json:"max_pairs,omitempty"`
	IPv4ExternalPort uint16 `json:"ipv4_external_port,omitempty"`
	IPv4HostOverride string `json:"ipv4_host_override,omitempty"`
}

func (s *Server) registerUTCRelayRoutes() {
	s.mux.HandleFunc("/api/v1/utc/relay/status", getOnly(s.handleUTCRelayStatus))
	s.mux.HandleFunc("/api/v1/utc/relay/toggle", s.handleUTCRelayToggle)
	s.mux.HandleFunc("/api/v1/utc/relay/config", s.handleUTCRelayConfig)
}

func (s *Server) handleUTCRelayStatus(w http.ResponseWriter, r *http.Request) {
	if s.UTCRelayStatus == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"success":     false,
			"reason_code": "UTC_RELAY_UNAVAILABLE",
			"message":     "本机个人 UTC 中转运行时未装配",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"data":    s.UTCRelayStatus(),
	})
}

func (s *Server) handleUTCRelayToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"success": false,
			"message": "PUT only",
		})
		return
	}
	s.withConfigMutation(s.handleUTCRelayTogglePut)(w, r)
}

func (s *Server) handleUTCRelayTogglePut(w http.ResponseWriter, r *http.Request) {
	if s.UTCRelaySetEnabled == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"success":     false,
			"reason_code": "UTC_RELAY_UNAVAILABLE",
			"message":     "本机个人 UTC 中转运行时未装配",
		})
		return
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || body.Enabled == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"success":     false,
			"reason_code": "INVALID_BODY",
			"message":     "enabled (boolean) is required",
		})
		return
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"success":     false,
			"reason_code": "INVALID_BODY",
			"message":     "unexpected trailing json",
		})
		return
	}
	st, err := s.UTCRelaySetEnabled(*body.Enabled)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{
			"success":     false,
			"reason_code": "UTC_RELAY_TOGGLE_FAILED",
			"message":     err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"data":    st,
	})
}

func (s *Server) handleUTCRelayConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"success": false,
			"message": "POST only",
		})
		return
	}
	s.withConfigMutation(s.handleUTCRelayConfigPost)(w, r)
}

func (s *Server) handleUTCRelayConfigPost(w http.ResponseWriter, r *http.Request) {
	if s.UTCRelayConfigure == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"success":     false,
			"reason_code": "UTC_RELAY_UNAVAILABLE",
			"message":     "本机个人 UTC 中转配置未装配",
		})
		return
	}
	var req UTCRelayConfigRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 8<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"success":     false,
			"reason_code": "INVALID_BODY",
			"message":     "invalid json: " + err.Error(),
		})
		return
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"success":     false,
			"reason_code": "INVALID_BODY",
			"message":     "unexpected trailing json",
		})
		return
	}
	if req.BandwidthMbps > 10000 {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"success":     false,
			"reason_code": "INVALID_BODY",
			"message":     "bandwidth_mbps must be 0..10000",
		})
		return
	}
	st, err := s.UTCRelayConfigure(req)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{
			"success":     false,
			"reason_code": "UTC_RELAY_CONFIG_FAILED",
			"message":     err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"data":    st,
	})
}
