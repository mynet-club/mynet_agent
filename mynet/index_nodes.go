package mynet

import (
	"fmt"
	"os"
	"strings"
)

// loadIndexNodes 从 gnb 的 address.conf 解析出 Index 索引节点（i|node_id|addr|port 或 is|...）。
func loadIndexNodes(addressConfPath string) []IndexNodeRow {
	b, err := os.ReadFile(addressConfPath)
	if err != nil {
		return nil
	}
	var out []IndexNodeRow
	seen := map[string]bool{}
	for _, rawLine := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) < 3 {
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(parts[0]))
		if !strings.Contains(kind, "i") {
			continue
		}
		nodeID := strings.TrimSpace(parts[1])
		addr := strings.TrimSpace(parts[2])
		if addr == "" {
			continue
		}
		port := 0
		if len(parts) >= 4 {
			fmt.Sscanf(strings.TrimSpace(parts[3]), "%d", &port)
		}
		key := fmt.Sprintf("%s|%s|%d", nodeID, addr, port)
		if seen[key] {
			continue
		}
		seen[key] = true
		if nodeID == "0" {
			nodeID = ""
		}
		out = append(out, IndexNodeRow{
			NodeID: nodeID,
			Addr:   addr,
			Port:   port,
			Kind:   kind,
		})
	}
	return out
}
