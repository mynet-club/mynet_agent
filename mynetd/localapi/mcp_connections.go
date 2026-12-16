package localapi

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/shared/utils"
)

func deviceRow(c auditNodeCandidate) netArgs {
	from := []string{}
	if c.Local {
		from = append(from, "local")
	}
	if c.Cloud {
		from = append(from, "cloud")
	}
	return netArgs{"node_id": c.NodeID, "node_name": c.NodeName, "network": c.Network, "last_seen": c.LastSeen,
		"role": normalizeTunnelRole(c.TunnelRole), "online": c.Online, "conflict": c.Conflict, "sources": from, "from_id": "local"}
}
func chooseDevice(all []auditNodeCandidate, args netArgs, side string) (auditNodeCandidate, netArgs) {
	id := strings.TrimSpace(strArg(args, side+"_id"))
	name := strings.TrimSpace(strArg(args, side+"_name"))
	if side == "source" && (id == "local" || id == "" && name == "") {
		return auditNodeCandidate{NodeID: "local", NodeName: "本机"}, nil
	}
	var matches []auditNodeCandidate
	for _, c := range all {
		if c.NodeID == "" {
			continue
		}
		if id != "" && id == c.NodeID || id == "" && (name == "" || strings.EqualFold(name, c.NodeName)) {
			matches = append(matches, c)
		}
	}
	if len(matches) == 1 && (id != "" || name != "") {
		return matches[0], nil
	}
	if len(matches) == 0 {
		return auditNodeCandidate{}, netArgs{"error": "未找到已管理的设备，请刷新设备列表。"}
	}
	opts := []netArgs{}
	for _, c := range matches {
		opts = append(opts, netArgs{"label": strings.TrimSpace(fmt.Sprintf("%s · %s %s %s", c.NodeName, c.NodeID, c.Network, c.LastSeen)), "value": c.NodeID})
	}
	prompt := "请选择目标设备"
	if side == "source" {
		prompt = "请选择来源设备"
	}
	return auditNodeCandidate{}, netArgs{"needs_input": true, "message": prompt, "questions": []netArgs{{"field": side + "_id", "prompt": prompt, "required": true, "input_type": "select", "options": opts}}}
}
func (s *Server) connectionCall(name string, args netArgs) (any, bool) {
	all := s.discoverAuditCandidates()
	if name == "get_network_topology" {
		rows := []netArgs{}
		for _, c := range all {
			rows = append(rows, deviceRow(c))
		}
		data := networkPage(rows, args)
		data["observed_at"] = time.Now().UTC()
		data["source_id"] = "local"
		return data, false
	}
	src, ask := chooseDevice(all, args, "source")
	if ask != nil {
		return ask, ask["error"] != nil
	}
	dst, ask := chooseDevice(all, args, "destination")
	if ask != nil {
		return ask, ask["error"] != nil
	}
	if src.NodeID == dst.NodeID {
		return netError("请选两台不同的设备")
	}
	data := netArgs{"source": deviceRow(src), "destination": deviceRow(dst), "checked_at": time.Now().UTC(), "reverse": "未测", "state": "partial"}
	if src.NodeID != "local" {
		n := &s.network
		n.mu.Lock()
		defer n.mu.Unlock()
		t := n.tasks[strArg(args, "task_id")]
		if t != nil && t.owner == strArg(args, "_owner") && !t.end.IsZero() && time.Since(t.end) < 30*time.Minute {
			data["checked_at"] = t.start
			for _, v := range t.sections["matrix"] {
				r := v.(netArgs)
				if r["from_id"] == src.NodeID && r["to_id"] == dst.NodeID {
					data["forward"] = r
					if r["error"] == nil && r["loss_pct"] != "N/A" {
						data["state"] = "measured"
					}
				}
				if r["to_id"] == src.NodeID && r["from_id"] == dst.NodeID {
					data["reverse"] = r
				}
			}
		}
		if data["forward"] == nil {
			data["forward"] = "未测"
			data["summary"] = "缺少来源设备到目标的观测。可使用已授权的节点间矩阵任务号继续。"
		} else {
			data["summary"] = "使用所选巡检的有向测量，未测方向保持未知。"
		}
		return data, false
	}
	if dst.VirtualIP == "" || dst.Conflict {
		data["summary"] = "设备状态冲突或缺少隧道地址，无法确认路径。"
		return data, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	report, row, anomalies := auditSingleNode(ctx, dst, defaultRemoteHealthAPIPort, defaultAuditPingCount, 6*time.Second, "")
	data["forward"] = row
	data["report"] = report
	data["anomalies"] = anomalies
	data["summary"] = fmt.Sprintf("本机 → %s，收到 %v/%v 个回包。反向未测。", dst.NodeName, row["received"], row["sent"])
	if row["error"] == nil && row["loss_pct"] != "N/A" {
		data["state"] = "measured"
	}
	if len(anomalies) > 0 {
		data["next"] = anomalies[0].RecommendedAction
		data["references"] = searchLocalKBAndContributions(utils.LocalConfDir(), []string{"connectivity", anomalies[0].Code}, 3)
	}
	return data, false
}
