package nodes

import "strings"

// TargetRunning describes the local deployment, not management-plane
// liveness or a directed peer connection.
func TargetRunning(status map[string]any, target string) bool {
	if target == "" || anyString(status["node_id"]) != target || status["online"] == false || status["config_mismatch"] == true {
		return false
	}
	if active := anyString(status["active_node_id"]); active != "" && active != target {
		return false
	}
	state, _ := status["state"].(string)
	return strings.EqualFold(state, "RUNNING") || state == "" && status["online"] == true
}
