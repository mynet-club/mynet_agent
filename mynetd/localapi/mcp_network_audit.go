package localapi

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"net"
	"net/http"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mynet-club/mynet_agent/shared/utils"
)

const (
	defaultAuditConcurrency = 4
	maxAuditConcurrency     = 8
	defaultAuditTimeoutSec  = 6
	minAuditTimeoutSec      = 2
	maxAuditTimeoutSec      = 15
	defaultAuditPingCount   = 3
	maxAuditPingCount       = 5
	defaultAuditMaxNodes    = 20
	maxAuditMaxNodes        = 50
	maxPeerMatrixSources    = 5
	maxPeerMatrixTargets    = 8
)

type pingProbeResult struct {
	TargetIP string
	Sent     int
	Received int
	LossPct  any // float64 (0..100) or "N/A"
	MinMS    any // float64 or "N/A"
	AvgMS    any // float64 or "N/A"
	MaxMS    any // float64 or "N/A"
	JitterMS any // float64 or "N/A"
	Error    string
}

// localPingProbeOverride 允许单元测试注入本机 ICMP ping 探针替身，避免依赖外部网络。
var localPingProbeOverride func(ctx context.Context, ip string, count int, timeout time.Duration) pingProbeResult

var (
	pingTransmittedRe = regexp.MustCompile(`(\d+)\s+packets?\s+transmitted,\s+(\d+)\s+(?:packets?\s+)?received`)
	pingLossPctRe     = regexp.MustCompile(`([0-9]+(?:\.[0-9]+)?)%\s+packet\s+loss`)
	pingRTTStatsRe    = regexp.MustCompile(`(?:round-trip|rtt)\s+min/avg/max(?:/(?:stddev|mdev))?\s*=\s*([0-9.]+)/([0-9.]+)/([0-9.]+)(?:/([0-9.]+))?\s*ms`)
)

type auditNodeCandidate struct {
	Local, Cloud, Conflict bool
	Network, LastSeen      string
	NodeID                 string
	NodeName               string
	VirtualIP              string
	CloudStatus            string
	TunnelRole             string
	Version                string
	Online                 bool
}

type auditNodeReport struct {
	NodeID       string   `json:"node_id"`
	NodeName     string   `json:"node_name"`
	VirtualIP    string   `json:"virtual_ip,omitempty"`
	Status       string   `json:"status"` // healthy | degraded | offline | unreachable
	Version      string   `json:"version,omitempty"`
	TunnelRole   string   `json:"tunnel_role"` // p2p | relay | local | unknown
	APIReachable bool     `json:"api_reachable"`
	APILatencyMS any      `json:"api_latency_ms"` // int64 or "N/A"
	SSHFallback  bool     `json:"ssh_fallback,omitempty"`
	GatewayOK    *bool    `json:"gateway_ok,omitempty"`
	DNSAnomaly   string   `json:"dns_anomaly,omitempty"`
	UTCAnomaly   string   `json:"utc_anomaly,omitempty"`
	Issues       []string `json:"issues,omitempty"`
}

type auditAnomalyItem struct {
	NodeID            string   `json:"node_id"`
	NodeName          string   `json:"node_name"`
	Severity          string   `json:"severity"` // critical | warning
	Code              string   `json:"code"`
	Detail            string   `json:"detail"`
	KBChunkIDs        []string `json:"kb_chunk_ids,omitempty"`
	RecommendedAction string   `json:"recommended_action,omitempty"`
}

func mcpNetworkAuditToolDefinitions() []mcpToolDef {
	return []mcpToolDef{
		{
			Name:        "network_health_audit",
			Description: "只读批量巡检整网或多个 MyNet 节点的健康状态（在线/离线/降级、版本、P2P/中继角色、旁路网关/DNS/UTC 异常）并生成延迟/丢包矩阵（默认本机→各节点，可选节点→节点互通矩阵），自动汇总异常并关联知识库 chunk 引用与排障建议。多节点请传 background=true 并用任务号查进度和分页。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"background": map[string]any{"type": "boolean", "description": "后台巡检"},
					"node_ids": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "可选：指定巡检的节点 ID 列表（留空则默认巡检全部在线节点）",
					},
					"node_names": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "可选：指定巡检的节点名称列表（不区分大小写）",
					},
					"include_offline": map[string]any{
						"type":        "boolean",
						"description": "可选：未显式指定节点时是否包含离线节点（默认 false，仅巡检在线节点）",
					},
					"include_peer_matrix": map[string]any{
						"type":        "boolean",
						"description": "可选：是否附加节点→节点互通延迟/丢包矩阵（默认 false；需在 ssh_targets 提供对应节点 SSH 地址）",
					},
					"ssh_targets": map[string]any{
						"type":                 "object",
						"additionalProperties": map[string]any{"type": "string"},
						"description":          "可选：节点 ID 或节点名到 SSH 目标（user@host）的映射，仅用于 API 不可达时的只读 SSH 回退诊断及可选节点间 ping 探针",
					},
					"api_port": map[string]any{
						"type":        "integer",
						"description": "可选：远端节点本机 API 端口（默认 8096）",
					},
					"ping_count": map[string]any{
						"type":        "integer",
						"description": "可选：每条链路延迟/丢包探测采样次数（默认 3，范围 1..5）",
					},
					"concurrency": map[string]any{
						"type":        "integer",
						"description": "可选：并发巡检上限（默认 4，范围 1..8）",
					},
					"timeout_sec": map[string]any{
						"type":        "integer",
						"description": "可选：单节点探测超时秒数（默认 6，范围 2..15）",
					},
					"max_nodes": map[string]any{
						"type":        "integer",
						"description": "可选：单次巡检最多覆盖节点数（默认 20，范围 1..50）",
					},
				},
			},
		},
	}
}

func (s *Server) executeMCPNetworkAuditTool(name string, args map[string]any) (any, bool, bool) {
	if name != "network_health_audit" {
		return nil, false, false
	}
	out, isErr := s.mcpNetworkHealthAudit(args)
	return out, isErr, true
}

func (s *Server) mcpNetworkHealthAudit(args map[string]any) (any, bool) {
	return s.auditWithContext(context.Background(), args)
}

func (s *Server) auditWithContext(parent context.Context, args netArgs) (any, bool) {
	if args["background"] == true {
		return s.startAudit(args)
	}
	n := &s.network
	n.mu.Lock()
	active := len(n.syncRuns)
	for _, t := range n.tasks {
		if t.end.IsZero() {
			active++
		}
	}
	if active >= 2 || n.closed {
		n.mu.Unlock()
		return netError("巡检任务已达上限或正在停止，请稍后再试")
	}
	ctx, cancel := context.WithTimeout(parent, 15*time.Minute)
	id := networkID()
	if n.syncRuns == nil {
		n.syncRuns = make(map[string]context.CancelFunc)
	}
	n.syncRuns[id] = cancel
	n.workers.Add(1)
	n.mu.Unlock()
	defer func() {
		cancel()
		n.mu.Lock()
		delete(n.syncRuns, id)
		n.mu.Unlock()
		n.workers.Done()
	}()
	if ctx.Err() != nil {
		return netError("巡检中断")
	}
	out, bad := s.runAudit(ctx, args, func(string, int) {})
	if ctx.Err() != nil {
		return netError("巡检中断")
	}
	if report, ok := out.(netArgs); ok && !bad {
		n.record(report, false)
	}
	return out, bad
}

func (s *Server) runAudit(ctx context.Context, args map[string]any, progress func(string, int)) (any, bool) {
	nodeIDs := toStringSlice(args["node_ids"])
	nodeNames := toStringSlice(args["node_names"])
	includeOffline, _ := args["include_offline"].(bool)
	includePeerMatrix, _ := args["include_peer_matrix"].(bool)

	apiPort := intArg(args, "api_port", defaultRemoteHealthAPIPort)
	if apiPort <= 0 || apiPort > 65535 {
		return map[string]any{"error": "api_port 必须在 1..65535 之间"}, true
	}
	pingCount := clampInt(intArg(args, "ping_count", defaultAuditPingCount), 1, maxAuditPingCount)
	concurrency := clampInt(intArg(args, "concurrency", defaultAuditConcurrency), 1, maxAuditConcurrency)
	timeoutSec := clampInt(intArg(args, "timeout_sec", defaultAuditTimeoutSec), minAuditTimeoutSec, maxAuditTimeoutSec)
	maxNodes := clampInt(intArg(args, "max_nodes", defaultAuditMaxNodes), 1, maxAuditMaxNodes)

	sshTargets := map[string]string{}
	if rawMap, ok := args["ssh_targets"].(map[string]any); ok {
		for k, v := range rawMap {
			key := strings.TrimSpace(k)
			target, _ := v.(string)
			target = strings.TrimSpace(target)
			if key == "" || target == "" {
				continue
			}
			if err := validateSSHTarget(target); err != nil {
				return map[string]any{"error": fmt.Sprintf("ssh_targets[%q] 格式不合法：%v", key, err)}, true
			}
			sshTargets[strings.ToLower(key)] = target
		}
	}

	allCandidates := s.discoverAuditCandidates()
	selected, truncated := filterAuditCandidates(allCandidates, nodeIDs, nodeNames, includeOffline, maxNodes)

	checkedAt := time.Now().UTC().Format(time.RFC3339)
	if len(selected) == 0 {
		return map[string]any{
			"checked_at":          checkedAt,
			"total_discovered":    len(allCandidates),
			"audited_count":       0,
			"summary":             map[string]any{"healthy": 0, "degraded": 0, "offline": 0, "unreachable": 0},
			"nodes":               []auditNodeReport{},
			"latency_matrix":      map[string]any{"local_to_nodes": []map[string]any{}, "methodology": buildLatencyMethodology(pingCount, timeoutSec, false)},
			"anomalies":           []auditAnomalyItem{},
			"suggested_actions":   []string{"请确认本机已登录云端或本地已同步对端列表；若需包含离线节点可传 include_offline=true"},
			"matched_kb_articles": []kbMatchResult{},
		}, false
	}

	progress("nodes", len(selected))
	timeout := time.Duration(timeoutSec) * time.Second
	reports := make([]auditNodeReport, len(selected))
	localMatrixRows := make([]map[string]any, len(selected))
	nodeAnomalies := make([][]auditAnomalyItem, len(selected))

	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, cand := range selected {
		wg.Add(1)
		go func(idx int, node auditNodeCandidate) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() {
				<-sem
				progress("node_done", 1)
				if r := recover(); r != nil {
					reports[idx] = auditNodeReport{
						NodeID:       node.NodeID,
						NodeName:     node.NodeName,
						VirtualIP:    node.VirtualIP,
						Status:       "unreachable",
						TunnelRole:   normalizeTunnelRole(node.TunnelRole),
						APIReachable: false,
						APILatencyMS: "N/A",
						Issues:       []string{fmt.Sprintf("单节点巡检异常：%v", r)},
					}
					localMatrixRows[idx] = map[string]any{
						"node_id":   node.NodeID,
						"node_name": node.NodeName,
						"target_ip": node.VirtualIP,
						"sent":      0,
						"received":  0,
						"loss_pct":  "N/A",
						"min_ms":    "N/A",
						"avg_ms":    "N/A",
						"max_ms":    "N/A",
						"jitter_ms": "N/A",
					}
				}
			}()

			sshTarget := lookupSSHTarget(sshTargets, node)
			rep, row, anoms := auditSingleNode(ctx, node, apiPort, pingCount, timeout, sshTarget)
			reports[idx] = rep
			localMatrixRows[idx] = row
			nodeAnomalies[idx] = anoms
		}(i, cand)
	}
	wg.Wait()
	if ctx.Err() != nil {
		return map[string]any{"error": "巡检中断"}, true
	}

	// 可选：节点→节点互通延迟/丢包矩阵（仅对提供 validated ssh_targets 的节点执行，严格有界）
	var peerMatrix []map[string]any
	peerMatrixNote := "默认仅探测本机→各节点；如需节点→节点互通矩阵，请传 include_peer_matrix=true 并提供对应节点的 ssh_targets"
	if includePeerMatrix {
		progress("matrix", 0)
		peerMatrix, peerMatrixNote = buildPeerToPeerMatrix(ctx, selected, sshTargets, pingCount, timeout, concurrency)
	}

	summary := map[string]int{"healthy": 0, "degraded": 0, "offline": 0, "unreachable": 0}
	for _, r := range reports {
		summary[r.Status]++
	}

	var allAnomalies []auditAnomalyItem
	kwSet := map[string]bool{}
	actionSet := map[string]bool{}
	for _, list := range nodeAnomalies {
		for _, a := range list {
			allAnomalies = append(allAnomalies, a)
			for _, cid := range a.KBChunkIDs {
				for _, part := range strings.Split(cid, "-") {
					if len(part) >= 2 && part != "tc" && part != "tt" && part != "nc" {
						kwSet[part] = true
					}
				}
			}
			if a.RecommendedAction != "" {
				actionSet[a.RecommendedAction] = true
			}
		}
	}
	if len(kwSet) == 0 {
		kwSet["connectivity"] = true
		kwSet["bbr"] = true
	}
	keywords := make([]string, 0, len(kwSet))
	for k := range kwSet {
		keywords = append(keywords, k)
	}
	sort.Strings(keywords)

	suggestedActions := make([]string, 0, len(actionSet))
	for act := range actionSet {
		suggestedActions = append(suggestedActions, act)
	}
	sort.Strings(suggestedActions)

	kbHits := searchLocalKBAndContributions(utils.LocalConfDir(), keywords, 5)

	latencyMatrix := map[string]any{
		"methodology":    buildLatencyMethodology(pingCount, timeoutSec, includePeerMatrix),
		"local_to_nodes": localMatrixRows,
	}
	if includePeerMatrix {
		latencyMatrix["peer_to_peer"] = peerMatrix
	}
	if peerMatrixNote != "" {
		latencyMatrix["peer_matrix_note"] = peerMatrixNote
	}

	resp := map[string]any{
		"checked_at":          checkedAt,
		"total_discovered":    len(allCandidates),
		"audited_count":       len(selected),
		"truncated":           truncated,
		"limits":              map[string]any{"concurrency": concurrency, "timeout_sec": timeoutSec, "ping_count": pingCount, "max_nodes": maxNodes},
		"summary":             summary,
		"nodes":               reports,
		"latency_matrix":      latencyMatrix,
		"anomalies":           allAnomalies,
		"anomalies_count":     len(allAnomalies),
		"suggested_actions":   suggestedActions,
		"matched_kb_articles": kbHits,
	}
	return resp, false
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func buildLatencyMethodology(pingCount, timeoutSec int, peerMatrix bool) map[string]any {
	scope := "local_to_nodes"
	if peerMatrix {
		scope = "local_to_nodes+peer_to_peer"
	}
	return map[string]any{
		"scope":            scope,
		"probe":            "ICMP ping (read-only)",
		"samples_per_link": pingCount,
		"timeout_sec":      timeoutSec,
		"stats":            "min_ms / avg_ms / max_ms / jitter_ms (max-min) / loss_pct",
		"failure_value":    "N/A",
	}
}

// discoverAuditCandidates 合并本机 /api/v1/node-status + /api/v1/peers/names 与云端 node_list。
func (s *Server) discoverAuditCandidates() []auditNodeCandidate {
	peerNames := map[string]string{}
	if rawNames, err := s.callLocalJSON(http.MethodGet, "/api/v1/peers/names", nil); err == nil {
		if m, ok := rawNames.(map[string]any); ok {
			src := m
			if nm, ok := m["names"].(map[string]any); ok {
				src = nm
			}
			for k, v := range src {
				if sVal, ok := v.(string); ok {
					peerNames[strings.TrimSpace(k)] = strings.TrimSpace(sVal)
				}
			}
		}
	}

	byKey := map[string]*auditNodeCandidate{}
	order := []string{}
	upsert := func(row map[string]any, fromLocal bool) {
		if row["is_self"] == true {
			return
		}
		id := firstStringField(row, "node_id", "id", "peer_id")
		name := firstStringField(row, "node_name", "name", "hostname", "alias")
		if name == "" && id != "" {
			name = peerNames[id]
		}
		ip := extractNodeIP(row)
		key := id
		if key == "" {
			key = strings.ToLower(name)
		}
		if key == "" {
			key = ip
		}
		if key == "" {
			return
		}
		cur, exists := byKey[key]
		if !exists {
			cur = &auditNodeCandidate{NodeID: id, NodeName: name}
			byKey[key] = cur
			order = append(order, key)
		}
		if cur.NodeID == "" && id != "" {
			cur.NodeID = id
		}
		if cur.NodeName == "" && name != "" {
			cur.NodeName = name
		}
		if cur.VirtualIP != "" && ip != "" && cur.VirtualIP != ip {
			cur.Conflict = true
		}
		if cur.VirtualIP == "" && ip != "" {
			cur.VirtualIP = ip
		}
		if fromLocal {
			cur.Local = true
		} else {
			cur.Cloud = true
		}
		if label := firstStringField(row, "network_name", "network_id", "group_name"); label != "" {
			cur.Network = label
		}
		if seen := firstStringField(row, "last_seen_at", "last_seen", "last_online_at"); seen != "" {
			cur.LastSeen = seen
		}
		if ver := firstStringField(row, "version", "agent_version", "mynet_version"); ver != "" && cur.Version == "" {
			cur.Version = ver
		}
		if role := firstStringField(row, "tunnel_role", "link", "link_type", "connection_type", "mode", "ipv4_mode"); role != "" {
			cur.TunnelRole = role
		}
		st := strings.ToLower(firstStringField(row, "node_status", "status", "state"))
		if cur.Local && !fromLocal && st != "" && cur.Online != isOnlineStatusString(st) {
			cur.Conflict = true
		}
		if st != "" {
			cur.CloudStatus = st
		}
		if onlineBool, ok := row["online"].(bool); ok {
			if onlineBool {
				cur.Online = true
			}
		} else if isOnlineStatusString(st) {
			cur.Online = true
		} else if fromLocal && ip != "" && st == "" {
			cur.Online = true
		}
	}

	if rawStatus, err := s.callLocalJSON(http.MethodGet, "/api/v1/node-status", nil); err == nil {
		if m, ok := rawStatus.(map[string]any); ok {
			for _, listKey := range []string{"peers", "nodes"} {
				if rows, ok := m[listKey].([]any); ok {
					for _, item := range rows {
						if row, ok := item.(map[string]any); ok {
							upsert(row, true)
						}
					}
				}
			}
		}
	}

	if out, isErr := s.mcpNodeList(); !isErr {
		if m, ok := out.(map[string]any); ok {
			if rows, ok := m["nodes"].([]map[string]any); ok {
				for _, row := range rows {
					upsert(row, false)
				}
			}
			if rows, ok := m["nodes"].([]any); ok {
				for _, item := range rows {
					if row, ok := item.(map[string]any); ok {
						upsert(row, false)
					}
				}
			}
		}
	}

	result := make([]auditNodeCandidate, 0, len(order))
	for _, key := range order {
		c := byKey[key]
		if c.NodeName == "" {
			c.NodeName = c.NodeID
		}
		result = append(result, *c)
	}
	return result
}

func isOnlineStatusString(st string) bool {
	switch strings.ToLower(strings.TrimSpace(st)) {
	case "1", "online", "active", "running", "healthy", "up", "connected", "direct":
		return true
	default:
		return false
	}
}

func filterAuditCandidates(
	all []auditNodeCandidate,
	nodeIDs, nodeNames []string,
	includeOffline bool,
	maxNodes int,
) ([]auditNodeCandidate, bool) {
	idSet := map[string]bool{}
	for _, id := range nodeIDs {
		if s := strings.TrimSpace(id); s != "" {
			idSet[s] = true
		}
	}
	nameSet := map[string]bool{}
	for _, n := range nodeNames {
		if s := strings.ToLower(strings.TrimSpace(n)); s != "" {
			nameSet[s] = true
		}
	}
	explicitFilter := len(idSet) > 0 || len(nameSet) > 0

	var matched []auditNodeCandidate
	for _, c := range all {
		if explicitFilter {
			if idSet[c.NodeID] || nameSet[strings.ToLower(c.NodeName)] {
				matched = append(matched, c)
			}
			continue
		}
		if includeOffline || c.Online {
			matched = append(matched, c)
		}
	}
	truncated := false
	if len(matched) > maxNodes {
		matched = matched[:maxNodes]
		truncated = true
	}
	return matched, truncated
}

func lookupSSHTarget(sshTargets map[string]string, node auditNodeCandidate) string {
	if len(sshTargets) == 0 {
		return ""
	}
	if node.NodeID != "" {
		if t, ok := sshTargets[strings.ToLower(node.NodeID)]; ok {
			return t
		}
	}
	if node.NodeName != "" {
		if t, ok := sshTargets[strings.ToLower(node.NodeName)]; ok {
			return t
		}
	}
	return ""
}

func normalizeTunnelRole(raw string) string {
	low := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case low == "":
		return "unknown"
	case strings.Contains(low, "indirect"):
		return "unknown"
	case low == "relay":
		return "relay"
	case strings.Contains(low, "direct") || strings.Contains(low, "p2p"):
		return "p2p"
	case strings.Contains(low, "local"):
		return "local"
	default:
		return "unknown"
	}
}

func auditSingleNode(ctx context.Context,
	node auditNodeCandidate,
	apiPort int,
	pingCount int,
	timeout time.Duration,
	sshTarget string,
) (auditNodeReport, map[string]any, []auditAnomalyItem) {
	rep := auditNodeReport{
		NodeID:       node.NodeID,
		NodeName:     node.NodeName,
		VirtualIP:    node.VirtualIP,
		Version:      node.Version,
		TunnelRole:   normalizeTunnelRole(node.TunnelRole),
		APIReachable: false,
		APILatencyMS: "N/A",
	}
	var anomalies []auditAnomalyItem
	addAnomaly := func(sev, code, detail string, kbIDs []string, recAction string) {
		rep.Issues = append(rep.Issues, detail)
		anomalies = append(anomalies, auditAnomalyItem{
			NodeID:            node.NodeID,
			NodeName:          node.NodeName,
			Severity:          sev,
			Code:              code,
			Detail:            detail,
			KBChunkIDs:        kbIDs,
			RecommendedAction: recAction,
		})
	}

	// 1) 本机 → 节点 ICMP 延迟/丢包探测
	var pingRes pingProbeResult
	if node.VirtualIP != "" {
		pingCtx, cancel := context.WithTimeout(ctx, timeout+2*time.Second)
		pingRes = runLocalPingProbe(pingCtx, node.VirtualIP, pingCount, timeout)
		cancel()
	} else {
		pingRes = naPingProbeResult("", "无隧道虚拟 IP")
	}

	matrixRow := map[string]any{
		"node_id":   node.NodeID,
		"node_name": node.NodeName,
		"target_ip": node.VirtualIP,
		"sent":      pingRes.Sent,
		"received":  pingRes.Received,
		"loss_pct":  pingRes.LossPct,
		"min_ms":    pingRes.MinMS,
		"avg_ms":    pingRes.AvgMS,
		"max_ms":    pingRes.MaxMS,
		"jitter_ms": pingRes.JitterMS,
	}
	if pingRes.Error != "" {
		matrixRow["error"] = pingRes.Error
		if pingRes.LossPct == "N/A" {
			addAnomaly("warning", "unmeasured", "本机到目标的延迟未测到", []string{"tc-overview"}, "remote_check_health")
		}
	}

	// 2) API 健康探测（复用 probeRemoteHealthAPI）
	var apiRes *remoteAPIHealthResult
	if node.VirtualIP != "" {
		baseURL := fmt.Sprintf("%s://%s:%d", "http", formatHostForURL(node.VirtualIP), apiPort)
		apiRes = probeRemoteHealthAPI(ctx, baseURL, "", timeout)
		rep.APIReachable = apiRes.Reachable
		if apiRes.Reachable {
			rep.APILatencyMS = apiRes.LatencyMS
			extractRemoteAPIHealthDetails(&rep, apiRes, addAnomaly)
		}
	}

	// 3) 若 API 不可达且调用方提供了白名单 SSH 目标，则复用既有只读 SSH 探针回退诊断
	var sshRes *remoteSSHHealthResult
	if !rep.APIReachable && sshTarget != "" {
		sshRes = probeRemoteHealthSSH(ctx, "ssh", sshTarget, 22, "", 10, timeout)
		if sshRes.Reachable {
			rep.SSHFallback = true
			if ver := sshRes.Facts["mynet_version"]; ver != "" && rep.Version == "" {
				rep.Version = ver
			}
			if sshRes.Facts["mynetd_running"] == "false" {
				addAnomaly("critical", "mynetd_down", "远端 mynetd 守护进程未运行（SSH 探测）", []string{"tc-step-a-config"}, "diagnose_network_tuning")
			}
			if sshRes.Facts["gnb_running"] == "false" {
				addAnomaly("critical", "gnb_down", "远端 gnb 隧道进程未运行（SSH 探测）", []string{"tc-step-a-config"}, "diagnose_network_tuning")
			}
		} else {
			addAnomaly("critical", "ssh_unreachable", "API 与回退 SSH 均不可达："+sshRes.Error, []string{"tc-overview", "tc-step-e-firewall"}, "remote_check_health")
		}
	}

	// 4) 丢包、高延迟、中继角色、连通性状态判定
	if loss, ok := pingRes.LossPct.(float64); ok {
		if loss >= 100 {
			if !node.Online && !rep.APIReachable && (sshRes == nil || !sshRes.Reachable) {
				rep.Status = "offline"
				addAnomaly("warning", "node_offline", "节点处于离线状态且隧道 ICMP 100% 丢包", []string{"tc-overview", "tc-step-a-config"}, "remote_check_health")
			} else {
				addAnomaly("critical", "ping_100_loss", fmt.Sprintf("隧道 ICMP 100%% 丢包（%d/%d 未回包）", pingRes.Received, pingRes.Sent), []string{"tc-step-d-routing", "tc-step-e-firewall"}, "diagnose_network_tuning")
			}
		} else if loss >= 5 {
			addAnomaly("warning", "high_packet_loss", fmt.Sprintf("隧道丢包偏高（%.1f%%，%d/%d）", loss, pingRes.Received, pingRes.Sent), []string{"tt-bbr-nodelay", "tt-quick-checklist"}, "diagnose_network_tuning")
		}
	}
	if avgMS, ok := pingRes.AvgMS.(float64); ok && avgMS >= 150 {
		addAnomaly("warning", "high_latency", fmt.Sprintf("隧道平均延迟偏高（%.1f ms）", avgMS), []string{"tt-bbr-nodelay", "tt-overview"}, "diagnose_network_tuning")
	}
	if jitterMS, ok := pingRes.JitterMS.(float64); ok && jitterMS >= 50 {
		addAnomaly("warning", "high_jitter", fmt.Sprintf("隧道延迟抖动偏高（%.1f ms）", jitterMS), []string{"tt-bbr-nodelay", "tt-quick-checklist"}, "diagnose_network_tuning")
	}
	if rep.TunnelRole == "relay" {
		addAnomaly("warning", "relay_mode", "隧道当前走中继/InDirect 模式，吞吐与延迟受限", []string{"tc-step-c-adjacency", "tc-step-e-firewall"}, "diagnose_network_tuning")
	}
	if !rep.APIReachable && pingRes.Received > 0 {
		addAnomaly("warning", "api_unreachable_ping_ok", "隧道 ICMP 可达但远端本机 API 未响应，请检查监听策略或防火墙", []string{"tc-step-a-config", "tc-step-e-firewall"}, "remote_check_health")
	}

	// 汇总单节点状态
	if rep.Status == "" {
		if !node.Online && !rep.APIReachable && pingRes.Received == 0 && (sshRes == nil || !sshRes.Reachable) {
			rep.Status = "offline"
		} else if !rep.APIReachable && pingRes.Received == 0 && (sshRes == nil || !sshRes.Reachable) {
			rep.Status = "unreachable"
		} else if len(anomalies) > 0 {
			rep.Status = "degraded"
		} else {
			rep.Status = "healthy"
		}
	}

	return rep, matrixRow, anomalies
}

func extractRemoteAPIHealthDetails(
	rep *auditNodeReport,
	apiRes *remoteAPIHealthResult,
	addAnomaly func(sev, code, detail string, kbIDs []string, recAction string),
) {
	if apiRes.StatusData != nil {
		if ver := firstStringField(apiRes.StatusData, "version", "agent_version"); ver != "" {
			rep.Version = ver
		}
		if gw, ok := apiRes.StatusData["gateway"].(map[string]any); ok {
			if conn, has := gw["connected"].(bool); has {
				rep.GatewayOK = &conn
				if !conn {
					addAnomaly("warning", "gateway_disconnected", "远端节点与控制面网关 WS 未连接", []string{"tc-step-a-config", "tc-step-e-firewall"}, "remote_check_health")
				}
			}
		}
		if dns, ok := apiRes.StatusData["dns"].(map[string]any); ok {
			if errMsg := firstStringField(dns, "error", "last_error"); errMsg != "" {
				rep.DNSAnomaly = errMsg
				addAnomaly("warning", "dns_anomaly", "DNS/分流模块异常："+errMsg, []string{"tc-step-d-routing"}, "diagnose_network_tuning")
			}
		}
		if utc, ok := apiRes.StatusData["utc"].(map[string]any); ok {
			if errMsg := firstStringField(utc, "error", "last_error"); errMsg != "" {
				rep.UTCAnomaly = errMsg
				addAnomaly("warning", "utc_anomaly", "UTC 加速/中转异常："+errMsg, []string{"tt-bbr-nodelay"}, "diagnose_network_tuning")
			}
		}
	}
	if apiRes.NodeData != nil {
		if ver := firstStringField(apiRes.NodeData, "version", "mynet_version"); ver != "" && rep.Version == "" {
			rep.Version = ver
		}
		if role := firstStringField(apiRes.NodeData, "tunnel_role", "link", "link_type", "connection_type"); role != "" && rep.TunnelRole == "unknown" {
			rep.TunnelRole = normalizeTunnelRole(role)
		}
		if st := strings.ToLower(firstStringField(apiRes.NodeData, "status", "state")); st == "failed" || st == "stopped" || st == "degraded" {
			addAnomaly("critical", "node_state_"+st, "远端节点运行态异常："+st, []string{"tc-step-a-config", "nc-q2-stop-failed"}, "diagnose_network_tuning")
		}
	}
}

func naPingProbeResult(ip, errMsg string) pingProbeResult {
	return pingProbeResult{
		TargetIP: ip,
		Sent:     0,
		Received: 0,
		LossPct:  "N/A",
		MinMS:    "N/A",
		AvgMS:    "N/A",
		MaxMS:    "N/A",
		JitterMS: "N/A",
		Error:    errMsg,
	}
}

func runLocalPingProbe(ctx context.Context, ip string, count int, timeout time.Duration) pingProbeResult {
	if net.ParseIP(ip) == nil {
		return naPingProbeResult(ip, "非法目标 IP")
	}
	if localPingProbeOverride != nil {
		return localPingProbeOverride(ctx, ip, count, timeout)
	}
	sec := int(math.Ceil(timeout.Seconds()))
	if sec < 1 {
		sec = 1
	}
	var args []string
	if runtime.GOOS == "darwin" {
		args = []string{"-n", "-c", strconv.Itoa(count), "-t", strconv.Itoa(sec), ip}
	} else {
		args = []string{"-n", "-c", strconv.Itoa(count), "-W", strconv.Itoa(sec), ip}
	}
	cmd := exec.CommandContext(ctx, "ping", args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	parsed := parsePingOutput(ip, count, out.String())
	if err != nil && parsed.Sent == 0 {
		parsed.Error = truncateOutput(strings.TrimSpace(err.Error()), 160)
	}
	return parsed
}

func parsePingOutput(ip string, expectedCount int, raw string) pingProbeResult {
	res := naPingProbeResult(ip, "")
	if m := pingTransmittedRe.FindStringSubmatch(raw); len(m) == 3 {
		sent, _ := strconv.Atoi(m[1])
		recv, _ := strconv.Atoi(m[2])
		res.Sent = sent
		res.Received = recv
		if sent > 0 {
			loss := math.Round((float64(sent-recv)/float64(sent))*1000) / 10
			res.LossPct = loss
		}
	} else if m := pingLossPctRe.FindStringSubmatch(raw); len(m) == 2 {
		if loss, err := strconv.ParseFloat(m[1], 64); err == nil {
			res.Sent = expectedCount
			res.LossPct = math.Round(loss*10) / 10
		}
	}
	if m := pingRTTStatsRe.FindStringSubmatch(raw); len(m) >= 4 {
		minV, err1 := strconv.ParseFloat(m[1], 64)
		avgV, err2 := strconv.ParseFloat(m[2], 64)
		maxV, err3 := strconv.ParseFloat(m[3], 64)
		if err1 == nil && err2 == nil && err3 == nil {
			res.MinMS = round1(minV)
			res.AvgMS = round1(avgV)
			res.MaxMS = round1(maxV)
			res.JitterMS = round1(maxV - minV)
		}
	}
	return res
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

// buildPeerToPeerMatrix 在提供 validated ssh_targets 时，有界并发探测节点→节点互通延迟/丢包。
func buildPeerToPeerMatrix(ctx context.Context,
	nodes []auditNodeCandidate,
	sshTargets map[string]string,
	pingCount int,
	timeout time.Duration,
	concurrency int,
) ([]map[string]any, string) {
	type srcItem struct {
		node   auditNodeCandidate
		target string
	}
	var sources []srcItem
	var targets []auditNodeCandidate
	for _, n := range nodes {
		if n.VirtualIP != "" && len(targets) < maxPeerMatrixTargets {
			targets = append(targets, n)
		}
		if t := lookupSSHTarget(sshTargets, n); t != "" && len(sources) < maxPeerMatrixSources {
			sources = append(sources, srcItem{node: n, target: t})
		}
	}
	if len(sources) == 0 {
		return []map[string]any{}, "已请求节点→节点矩阵，但未在 ssh_targets 中提供任何节点的 SSH 地址，已跳过"
	}
	if len(targets) < 2 {
		return []map[string]any{}, "可用虚拟 IP 节点不足 2 个，已跳过节点→节点矩阵"
	}

	results := make([][]map[string]any, len(sources))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, src := range sources {
		wg.Add(1)
		go func(idx int, sItem srcItem) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()

			var dstList []auditNodeCandidate
			for _, dst := range targets {
				if dst.NodeID != "" && dst.NodeID == sItem.node.NodeID {
					continue
				}
				if dst.VirtualIP == sItem.node.VirtualIP {
					continue
				}
				dstList = append(dstList, dst)
			}
			if len(dstList) == 0 {
				return
			}
			script := buildPeerPingBatchScript(dstList, pingCount, int(math.Ceil(timeout.Seconds())))
			runCtx, cancel := context.WithTimeout(ctx, timeout*time.Duration(len(dstList))+5*time.Second)
			defer cancel()

			execFn := runRemoteShell
			if mcpRemoteExecOverride != nil {
				execFn = mcpRemoteExecOverride
			}
			rawOut, err := execFn(runCtx, "ssh", sItem.target, 22, "", "", script)
			var rows []map[string]any
			if err != nil {
				for _, dst := range dstList {
					rows = append(rows, map[string]any{
						"from_id": sItem.node.NodeID, "to_id": dst.NodeID, "from_node": sItem.node.NodeName,
						"to_node":  dst.NodeName,
						"to_ip":    dst.VirtualIP,
						"loss_pct": "N/A",
						"avg_ms":   "N/A",
						"error":    "SSH 探针失败：" + redactSecretsString(truncateOutput(err.Error(), 120)),
					})
				}
				results[idx] = rows
				return
			}
			sections := splitPeerPingSections(rawOut)
			for _, dst := range dstList {
				parsed := parsePingOutput(dst.VirtualIP, pingCount, sections[dst.VirtualIP])
				rows = append(rows, map[string]any{
					"from_id": sItem.node.NodeID, "to_id": dst.NodeID, "from_node": sItem.node.NodeName,
					"to_node":   dst.NodeName,
					"to_ip":     dst.VirtualIP,
					"sent":      parsed.Sent,
					"received":  parsed.Received,
					"loss_pct":  parsed.LossPct,
					"min_ms":    parsed.MinMS,
					"avg_ms":    parsed.AvgMS,
					"max_ms":    parsed.MaxMS,
					"jitter_ms": parsed.JitterMS,
				})
			}
			results[idx] = rows
		}(i, src)
	}
	wg.Wait()

	var flat []map[string]any
	for _, batch := range results {
		flat = append(flat, batch...)
	}
	return flat, fmt.Sprintf("已完成 %d 个源节点到 %d 个目标节点的只读互通采样（上限 %d×%d）", len(sources), len(targets), maxPeerMatrixSources, maxPeerMatrixTargets)
}

func buildPeerPingBatchScript(targets []auditNodeCandidate, count, timeoutSec int) string {
	var b strings.Builder
	b.WriteString("set +e\n")
	for _, dst := range targets {
		if net.ParseIP(dst.VirtualIP) == nil {
			continue
		}
		b.WriteString(fmt.Sprintf("echo \"===PEER:%s===\"\n", dst.VirtualIP))
		b.WriteString(fmt.Sprintf("ping -n -c %d -W %d %s 2>&1 || true\n", count, timeoutSec, dst.VirtualIP))
	}
	return b.String()
}

func splitPeerPingSections(raw string) map[string]string {
	out := map[string]string{}
	var curKey string
	var buf strings.Builder
	flush := func() {
		if curKey != "" {
			out[curKey] = buf.String()
		}
		buf.Reset()
	}
	for _, line := range strings.Split(raw, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "===PEER:") && strings.HasSuffix(trim, "===") {
			flush()
			curKey = strings.TrimSuffix(strings.TrimPrefix(trim, "===PEER:"), "===")
			continue
		}
		if curKey != "" {
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	flush()
	return out
}
