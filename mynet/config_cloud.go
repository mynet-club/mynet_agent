package mynet

import (
	"encoding/json"
	"fmt"
	"runtime"
	"strconv"
)

// allCloudNodes follows the API paginator instead of confusing cached profiles
// with the user's inventory. It never follows a server-supplied foreign URL.
func allCloudNodes(c *backClient) ([]any, error) {
	rows := []any{}
	for page := 1; page <= 1000; page++ {
		var raw map[string]any
		if err := c.getEnveloped(fmt.Sprintf("/api/v1/nodes?page=%d&per_page=100", page), &raw); err != nil {
			return nil, err
		}
		p := raw
		if n, ok := raw["nodes"].(map[string]any); ok {
			p = n
		}
		items, ok := p["data"].([]any)
		if !ok {
			return nil, fmt.Errorf("节点列表响应格式不正确")
		}
		rows = append(rows, items...)
		last, _ := p["last_page"].(float64)
		next, _ := p["next_page_url"].(string)
		if last <= float64(page) && next == "" {
			return rows, nil
		}
	}
	return nil, fmt.Errorf("节点列表分页超过上限，未返回部分结果")
}

func configFaceCloud() int {
	c := LoadCredential()
	if c == nil || c.Token == "" {
		return printJSON(map[string]any{"need_login": true, "error": "need_login"})
	}
	rows, err := allCloudNodes(newBackClientFor(c))
	if err != nil {
		return printJSON(map[string]any{"error": err.Error()})
	}
	if runtime.GOOS == "android" && len(rows) > 0 {
		addDeviceHints(newBackClientQuick(c), rows)
	}
	return printJSON(map[string]any{"nodes": rows, "total": len(rows)})
}

// Match desktop device classification without forwarding the full hardware or
// network snapshot. Optional metadata must not prevent loading the inventory.
func addDeviceHints(c *backClient, rows []any) {
	byID := make(map[string]map[string]any)
	var ids []string
	for _, v := range rows {
		row, ok := v.(map[string]any)
		if !ok {
			continue
		}
		id := fmt.Sprint(row["node_id"])
		if n, ok := row["node_id"].(float64); ok {
			id = strconv.FormatFloat(n, 'f', -1, 64)
		}
		if n, err := strconv.ParseUint(id, 10, 64); err != nil || n == 0 {
			continue
		}
		byID[id] = row
		ids = append(ids, id)
	}
	for len(ids) > 0 {
		n := min(len(ids), 100)
		raw, code, err := c.doJSON("POST", "/api/v1/nodes/deviceinfo", map[string]any{"node_ids": ids[:n]})
		if err != nil || code != 200 {
			return
		}
		var reply struct {
			Success bool
			Data    struct {
				Devices []struct {
					ID   json.Number    `json:"node_id"`
					Info map[string]any `json:"device_info"`
				}
			}
		}
		if json.Unmarshal(raw, &reply) != nil || !reply.Success {
			return
		}
		for _, device := range reply.Data.Devices {
			row := byID[device.ID.String()]
			if row == nil {
				continue
			}
			for _, key := range []string{"os_name", "hardware_model", "device_model", "device_type", "kernel_version", "virtualization", "cloud_provider"} {
				if value, ok := device.Info[key].(string); ok && value != "" {
					row[key] = value
				}
			}
		}
		ids = ids[n:]
	}
}
