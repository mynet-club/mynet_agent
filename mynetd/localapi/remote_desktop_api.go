package localapi

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
)

func (s *Server) registerRemoteDesktopRoutes() {
	s.mux.HandleFunc("/api/v1/remote-desktop/status", s.handleRemoteDesktopStatus)
	s.mux.HandleFunc("/api/v1/remote-desktop/start", s.withConfigMutation(s.handleRemoteDesktopStart))
	s.mux.HandleFunc("/api/v1/remote-desktop/stop", s.withConfigMutation(s.handleRemoteDesktopStop))
	s.mux.HandleFunc("/api/v1/remote-desktop/open", s.handleRemoteDesktopOpen)
}

func (s *Server) handleRemoteDesktopStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "GET only"})
		return
	}
	if s.Ops == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "message": "executor unavailable"})
		return
	}
	out, err := s.Ops([]string{"remote-desktop", "status"})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": out})
}

func (s *Server) handleRemoteDesktopStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "POST only"})
		return
	}
	var body struct {
		PeerVIP   string `json:"peer_vip"`
		SessionID string `json:"session_id"`
		Port      int    `json:"port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "invalid json"})
		return
	}
	peerVIP := strings.TrimSpace(body.PeerVIP)
	if peerVIP != "" && net.ParseIP(peerVIP) == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "invalid peer_vip"})
		return
	}
	if s.Ops == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "message": "executor unavailable"})
		return
	}
	argv := []string{"remote-desktop", "start"}
	if peerVIP != "" {
		argv = append(argv, "--peer-vip", peerVIP)
	}
	if strings.TrimSpace(body.SessionID) != "" {
		argv = append(argv, "--session-id", strings.TrimSpace(body.SessionID))
	}
	if body.Port > 0 && body.Port <= 65535 {
		argv = append(argv, "--port", fmt.Sprintf("%d", body.Port))
	}
	out, err := s.Ops(argv)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"success": false,
			"message": err.Error(),
			"data":    out,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": out})
}

func (s *Server) handleRemoteDesktopStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "POST only"})
		return
	}
	var body struct {
		SessionID string `json:"session_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if s.Ops == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "message": "executor unavailable"})
		return
	}
	argv := []string{"remote-desktop", "stop"}
	if strings.TrimSpace(body.SessionID) != "" {
		argv = append(argv, "--session-id", strings.TrimSpace(body.SessionID))
	}
	out, err := s.Ops(argv)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"success": false, "message": err.Error(), "data": out})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": out})
}

func (s *Server) handleRemoteDesktopOpen(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "POST only"})
		return
	}
	var body struct {
		VIP      string `json:"vip"`
		Port     int    `json:"port"`
		Protocol string `json:"protocol"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "invalid json"})
		return
	}
	vip := strings.TrimSpace(body.VIP)
	if net.ParseIP(vip) == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "invalid target vip"})
		return
	}
	if s.Ops == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "message": "executor unavailable"})
		return
	}
	argv := []string{"remote-desktop", "open", "--vip", vip}
	if body.Port > 0 && body.Port <= 65535 {
		argv = append(argv, "--port", fmt.Sprintf("%d", body.Port))
	}
	proto := strings.ToLower(strings.TrimSpace(body.Protocol))
	if proto == "vnc" || proto == "rdp" {
		argv = append(argv, "--protocol", proto)
	}
	out, err := s.Ops(argv)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"success": false, "message": err.Error(), "data": out})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": out})
}
