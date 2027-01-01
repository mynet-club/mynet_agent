package mynet

import (
	"encoding/json"
	"fmt"
	"github.com/mynet-club/mynet_agent/shared/utils"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"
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
	if mobileDeviceMetadata(runtime.GOOS) && len(rows) > 0 {
		ips := addDeviceHints(newBackClientQuick(c), rows)
		// Only Android consumes the private candidate file.
		if runtime.GOOS == "android" && ips != nil {
			form, self := utils.ActiveNodeInfo()
			if dir, e := utils.NodeRuntimePath(form, self); e == nil {
				saveLANHints(filepath.Dir(dir), self, ips)
			}
		}
	}
	return printJSON(map[string]any{"nodes": rows, "total": len(rows)})
}

func mobileDeviceMetadata(platform string) bool {
	return platform == "android" || platform == "ios"
}

// Match desktop device classification without forwarding the full hardware or
// network snapshot. Optional metadata must not prevent loading the inventory.
func addDeviceHints(c *backClient, rows []any) map[string][]string {
	hints := make(map[string][]string)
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
			return nil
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
			return nil
		}
		for _, device := range reply.Data.Devices {
			row := byID[device.ID.String()]
			if row == nil {
				continue
			}
			if ips, ok := device.Info["local_ips"].([]any); ok {
				for _, v := range ips {
					raw, _ := v.(string)
					if ip, err := netip.ParseAddr(raw); err == nil && ip.Is4() && ip.IsPrivate() && len(hints[device.ID.String()]) < 8 {
						hints[device.ID.String()] = append(hints[device.ID.String()], ip.String())
					}
				}
			}
			if wifi, ok := device.Info["wifi_capable"].(bool); ok {
				row["wifi_capable"] = wifi
			}
			for _, key := range []string{"os_name", "manufacturer", "brand", "model", "hardware_model", "device_model", "device_type", "kernel_version", "virtualization", "cloud_provider"} {
				if value, ok := device.Info[key].(string); ok && value != "" {
					row[key] = value
				}
			}
		}
		ids = ids[n:]
	}
	return hints
}

// Only the app-private GNB runtime sees these short-lived candidate addresses.
// They are never added to the UI inventory or treated as authenticated routes.
func saveLANHints(dir, self string, hints map[string][]string) {
	if id, e := strconv.ParseUint(self, 10, 64); e != nil || id == 0 {
		return
	}
	f, e := os.CreateTemp(dir, ".lan-*")
	if e != nil {
		return
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, e = fmt.Fprintln(f, self, time.Now().Unix()+600); e != nil {
		return
	}
	for peer, ips := range hints {
		if peer == self {
			continue
		}
		for _, ip := range ips {
			if _, e = fmt.Fprintln(f, peer, ip); e != nil {
				return
			}
		}
	}
	if f.Close() == nil {
		_ = os.Rename(f.Name(), filepath.Join(dir, ".lan-"+self))
	}
}
