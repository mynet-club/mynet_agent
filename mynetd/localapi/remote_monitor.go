package localapi

import (
	"encoding/json"
	"net/http"
)

// handleRemoteMonitor 本机远程监控与云端指令执行策略（GET 读 / POST·PUT 写）。
//
// 消费方是 mynetd 的事件分派器（events.go:executeOne），同时供 OpenWrt LuCI 桥与
// PC 端本地设置页共用同一套权威实现（不暴露 mynetd.json 路径细节给上层 UI）。
func (s *Server) handleRemoteMonitor(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		enabled := true
		if s.RemoteMonitorGet != nil {
			enabled = s.RemoteMonitorGet()
		}
		writeJSON(w, 200, map[string]any{
			"success": true,
			"data": map[string]any{
				"enabled": enabled,
			},
		})
	case http.MethodPost, http.MethodPut:
		s.withConfigMutation(func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				Enabled *bool `json:"enabled"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Enabled == nil {
				writeJSON(w, 400, map[string]any{"success": false, "message": "enabled (boolean) required"})
				return
			}
			if s.RemoteMonitorSet == nil {
				writeJSON(w, 503, map[string]any{"success": false, "message": "remote monitor policy store not configured"})
				return
			}
			if err := s.RemoteMonitorSet(*body.Enabled); err != nil {
				writeJSON(w, 500, map[string]any{"success": false, "message": err.Error()})
				return
			}
			writeJSON(w, 200, map[string]any{
				"success": true,
				"data": map[string]any{
					"enabled": *body.Enabled,
				},
			})
		})(w, r)
	default:
		writeJSON(w, 405, map[string]any{"success": false, "message": "GET/POST/PUT only"})
	}
}
