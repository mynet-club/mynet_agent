package localapi

import (
	"encoding/json"
	"net/http"

	"github.com/mynet-club/mynet_agent/mynetd/nodes"
)

// handleNodeStatus reads a shared snapshot and adds request-specific fields after decoding.
func (s *Server) handleNodeStatus(w http.ResponseWriter, r *http.Request) {
	argv := []string{"node-status", "--json"}
	if r.URL.Query().Get("activity") == "1" {
		argv = append(argv, "--activity")
	}
	out, err := s.readOps(argv)
	if err != nil {
		payload := map[string]any{"success": false, "message": err.Error()}
		if m, ok := out.(map[string]any); ok {
			if v, ok := m["stderr"]; ok {
				payload["stderr"] = v
			}
		}
		writeJSON(w, 500, payload)
		return
	}
	// defaultExecMynet 信封：{stdout: "...json..."}
	var st map[string]any
	m, _ := out.(map[string]any)
	stdout, _ := m["stdout"].(string)
	if err := json.Unmarshal([]byte(stdout), &st); err != nil {
		writeJSON(w, 500, map[string]any{
			"success": false,
			"message": "执行器 status JSON 不可解析",
			"stderr":  m["stderr"],
		})
		return
	}
	if st != nil && s.MachineID != nil {
		st["machine_id"] = s.MachineID()
	}
	reply := map[string]any{"success": true, "data": st}
	if id := r.URL.Query().Get("expected_node_id"); id != "" {
		reply["target_running"] = nodes.TargetRunning(st, id)
	}
	writeJSON(w, 200, reply)
}
