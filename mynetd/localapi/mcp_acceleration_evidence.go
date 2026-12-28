package localapi

import "net/http"

// Return only scalar observations. Never forward plugin configs, target IPs,
// cloud owner data or raw errors to a model.
func evidenceFields(row map[string]any, keys ...string) map[string]any {
	out := map[string]any{}
	for _, k := range keys {
		switch row[k].(type) {
		case string, bool, float64:
			out[k] = row[k]
		}
	}
	return out
}

func (s *Server) readAccelerationEvidence(path string) (any, bool) {
	raw, err := s.callLocalJSON(http.MethodGet, path, nil)
	data, ok := raw.(map[string]any)
	unavailable := map[string]any{"error": "暂无法获取加速状态，请检查本机服务及登录授权", "state": "unknown"}
	if err != nil || !ok {
		return unavailable, true
	}
	var out map[string]any
	var rows []any
	var fields []string
	if path == "/api/v1/smart-gateway/state" {
		intent, ok := data["intent"].(map[string]any)
		if !ok {
			return unavailable, true
		}
		out = evidenceFields(intent, "enabled", "default_policy")
		out["revision"] = data["revision"]
		out["trial_active"] = data["trial"] != nil
		groups, _ := intent["groups"].([]any)
		assignments, _ := intent["assignments"].([]any)
		counts := map[string]int{}
		for _, v := range assignments {
			a, _ := v.(map[string]any)
			if id, _ := a["group_id"].(string); id != "" {
				counts[id]++
			}
		}
		summary := []map[string]any{}
		for _, v := range groups {
			g, _ := v.(map[string]any)
			id, _ := g["group_id"].(string)
			row := evidenceFields(g, "group_id", "name", "policy_ref")
			row["assigned"] = counts[id]
			summary = append(summary, row)
		}
		out["groups"] = summary
		dns, _ := intent["dns"].(map[string]any)
		out["dns"] = evidenceFields(dns, "mode")
		status, _ := data["dns_status"].(map[string]any)
		health, _ := status["health"].([]any)
		var probes []map[string]any
		for _, v := range health {
			row, _ := v.(map[string]any)
			probes = append(probes, evidenceFields(row, "state", "pool", "samples", "successes", "selected", "latency_ms"))
		}
		out["dns_health"] = probes
		return out, false
	}
	if path == "/api/v1/acceleration/devices" {
		capability, _ := data["capability"].(map[string]any)
		out = map[string]any{"capability": evidenceFields(capability, "effective_enabled", "blocked_by", "blocked_reason")}
		rows, ok = data["devices"].([]any)
		fields = []string{"node_id", "node_name", "access_source", "proxy_server_state", "selectable", "linked_to_consumer", "unavailable_reason"}
	} else {
		runtime, _ := data["exit_runtime"].(map[string]any)
		summary, _ := runtime["summary"].(map[string]any)
		if summary == nil {
			return unavailable, true
		}
		out = evidenceFields(summary, "at", "active_order", "has_active_exit", "total_configured", "total_reachable")
		rows, ok = summary["entries"].([]any)
		if summary["total_configured"] == float64(0) && summary["entries"] == nil {
			ok = true
		}
		fields = []string{"node_id", "driver", "link", "enabled", "reachable", "recovering", "order", "active_tier", "rtt_ms", "last_ping"}
	}
	if !ok {
		return unavailable, true
	}
	items := []map[string]any{}
	for _, entry := range rows {
		if len(items) >= 50 {
			break
		}
		row, ok := entry.(map[string]any)
		if !ok {
			return unavailable, true
		}
		item := evidenceFields(row, fields...)
		if item["reachable"] != true {
			delete(item, "recovering")
		}
		items = append(items, item)
	}
	out["total"] = len(rows)
	out["items"] = items
	return out, false
}
