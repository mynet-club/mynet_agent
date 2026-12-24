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

// GatewayStatusSnapshot captures the authoritative control-plane gateway and
// local configuration projection health for both daemon and embedded runtimes.
type GatewayStatusSnapshot struct {
	Connected       bool
	Gateway         string
	LastConnectedAt string
	GatewayError    string
	ConfigError     string
	LastError       string
}

// BuildGatewayStatus produces the canonical /api/v1/status "gateway" payload
// so daemon, embedded mobile hosts, and localapi fallbacks share one schema.
func BuildGatewayStatus(snap GatewayStatusSnapshot) map[string]any {
	lastErr := strings.TrimSpace(snap.LastError)
	if lastErr == "" {
		if ce := strings.TrimSpace(snap.ConfigError); ce != "" {
			lastErr = ce
		} else if !snap.Connected {
			lastErr = strings.TrimSpace(snap.GatewayError)
		}
	}
	out := map[string]any{
		"connected":  snap.Connected,
		"gateway":    strings.TrimSpace(snap.Gateway),
		"last_error": lastErr,
	}
	if lca := strings.TrimSpace(snap.LastConnectedAt); lca != "" {
		out["last_connected_at"] = lca
	}
	if ge := strings.TrimSpace(snap.GatewayError); ge != "" {
		out["gateway_error"] = ge
	}
	if ce := strings.TrimSpace(snap.ConfigError); ce != "" {
		out["config_error"] = ce
	}
	return out
}
