package localapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/mynet-club/mynet_agent/shared/utils"
)

type netArgs = map[string]any

func networkID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}
func netError(msg string) (any, bool) { return netArgs{"error": msg}, true }

type networkService struct {
	// When both locks are needed acquire historyMu first. Task polling never waits on disk.
	historyMu sync.Mutex
	syncRuns  map[string]context.CancelFunc
	mu        sync.Mutex
	tuningMu  sync.Mutex
	tasks     map[string]*auditTask
	stop      context.CancelFunc
	closed    bool
	workers   sync.WaitGroup
	loaded    bool
	history   networkHistory
	ops       map[string]*networkOperation
}
type auditTask struct {
	owner, id, state, stage, reason string
	start, end                      time.Time
	cancel                          context.CancelFunc
	done, total                     int
	scope                           []string
	summary                         netArgs
	sections                        map[string][]any
	scheduled                       bool
}

func (n *networkService) close() {
	n.mu.Lock()
	n.closed = true
	if n.stop != nil {
		n.stop()
	}
	for _, cancel := range n.syncRuns {
		cancel()
	}
	for _, task := range n.tasks {
		task.cancel()
	}
	n.mu.Unlock()
	n.workers.Wait()
}
func (n *networkService) prune(now time.Time) {
	for k, t := range n.tasks {
		if !t.end.IsZero() && now.Sub(t.end) > 30*time.Minute {
			delete(n.tasks, k)
		}
	}
	for k, op := range n.ops {
		if !op.busy && now.After(op.expires) {
			delete(n.ops, k)
		}
	}
}

func (n *networkService) getTask(id, owner string) (netArgs, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.prune(time.Now())
	t := n.tasks[strings.TrimSpace(id)]
	if t == nil || t.scheduled || t.owner != owner {
		return nil, false
	}
	return t.status(), true
}

func (n *networkService) taskStateVersion(id, owner string) (string, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.prune(time.Now())
	t := n.tasks[strings.TrimSpace(id)]
	if t == nil || t.scheduled || t.owner != owner {
		return "", false
	}
	return hashCanonicalJSON(map[string]any{
		"id":    t.id,
		"owner": t.owner,
		"state": t.state,
		// Progress may advance while the native confirmation is open.
		"scope":  t.scope,
		"start":  t.start,
		"active": t.end.IsZero(),
	}), true
}
func (t *auditTask) status() netArgs {
	end := t.end
	if end.IsZero() {
		end = time.Now()
	}
	data := netArgs{"task_id": t.id, "state": t.state, "stage": t.stage, "started_at": t.start, "elapsed_sec": int(end.Sub(t.start).Seconds()), "completed": t.done, "total": t.total, "scope": t.scope}
	if t.reason != "" {
		data["reason"] = t.reason
	}
	if t.summary != nil {
		data["report"] = t.summary
	}
	if !t.end.IsZero() {
		data["ended_at"] = t.end
		data["expires_at"] = t.end.Add(30 * time.Minute)
	}
	return data
}
func (s *Server) startAudit(args netArgs) (any, bool) {
	return s.launchAudit(args, false)
}
func (s *Server) launchAudit(args netArgs, scheduled bool) (any, bool) {
	n := &s.network
	if scheduled {
		n.historyMu.Lock()
		defer n.historyMu.Unlock()
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if scheduled && !n.history.Policy.Enabled {
		return netError("已暂停")
	}
	if n.closed {
		return netError("服务正在停止")
	}
	if n.tasks == nil {
		n.tasks = make(map[string]*auditTask)
	}
	n.prune(time.Now())
	active := len(n.syncRuns)
	for _, t := range n.tasks {
		if t.end.IsZero() {
			active++
			if scheduled && t.scheduled {
				return netError("定期巡检尚未结束")
			}
		}
	}
	if active >= 2 || len(n.tasks) >= 32 {
		return netError("巡检任务已达上限，请稍后再试")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	task := &auditTask{scheduled: scheduled, owner: strArg(args, "_owner"), id: networkID(), state: "running", stage: "discover", start: time.Now().UTC(), cancel: cancel, scope: append(toStringSlice(args["node_ids"]), toStringSlice(args["node_names"])...)}
	if len(task.scope) == 0 {
		task.scope = []string{"all"}
	}
	n.tasks[task.id] = task
	n.workers.Add(1)
	go func() {
		defer n.workers.Done()
		defer cancel()
		progress := func(stage string, count int) {
			n.mu.Lock()
			defer n.mu.Unlock()
			if ctx.Err() != nil {
				return
			}
			if stage == "node_done" {
				task.done += count
				return
			}
			task.stage = stage
			if stage == "nodes" {
				task.total = count
			}
		}
		var report netArgs
		var bad bool
		var completed auditTask
		func() {
			defer func() {
				if recover() != nil {
					bad = true
				}
			}()
			out, failed := s.runAudit(ctx, args, progress)
			report, _ = out.(netArgs)
			bad = failed
			if !bad && report != nil && ctx.Err() == nil {
				completed.total = task.total
				completed.complete(report)
			}
		}()
		n.mu.Lock()
		record := false
		task.end = time.Now().UTC()
		switch {
		case ctx.Err() == context.Canceled:
			task.state = "cancelled"
		case ctx.Err() == context.DeadlineExceeded:
			task.state = "interrupted"
			task.reason = "任务超过 15 分钟"
		case bad || report == nil:
			task.state = "failed"
			task.reason = redactSecretsString(strArg(report, "error"))
		default:
			task.state, task.stage, task.reason = completed.state, completed.stage, completed.reason
			task.summary, task.sections = completed.summary, completed.sections
			record = true
		}
		n.mu.Unlock()
		if record {
			n.record(report, scheduled)
		}
	}()
	return task.status(), false
}
func (t *auditTask) complete(report netArgs) {
	t.state = "completed"
	t.stage = "finished"
	t.summary = netArgs{}
	for _, k := range []string{"checked_at", "audited_count", "total_discovered", "truncated", "summary", "anomalies_count", "suggested_actions"} {
		if val, ok := report[k]; ok {
			t.summary[k] = val
		}
	}
	matrix, _ := report["latency_matrix"].(netArgs)
	t.summary["methodology"] = matrix["methodology"]
	t.summary["peer_matrix_note"] = matrix["peer_matrix_note"]
	if m, ok := matrix["methodology"].(netArgs); ok && m["scope"] == "local_to_nodes+peer_to_peer" {
		rows, _ := matrix["peer_to_peer"].([]netArgs)
		if len(rows) < t.total*(t.total-1) {
			t.state = "partial"
			t.reason = "部分节点间方向未测，缺少来源或超过采样上限"
		}
	}
	t.sections = map[string][]any{}
	for k, src := range (netArgs{"nodes": report["nodes"], "anomalies": report["anomalies"], "kb": report["matched_kb_articles"], "local": matrix["local_to_nodes"], "matrix": matrix["peer_to_peer"]}) {
		// Matrix rows are already plain values owned by the completed audit.
		if rows, ok := src.([]netArgs); ok {
			items := make([]any, len(rows))
			for i, row := range rows {
				items[i] = row
			}
			t.sections[k] = items
			continue
		}
		raw, _ := json.Marshal(src)
		var items []any
		_ = json.Unmarshal(raw, &items)
		t.sections[k] = items
	}
	if len(t.sections["nodes"]) == 0 || report["truncated"] == true {
		t.state = "partial"
	}
	for _, row := range append(append([]any{}, t.sections["local"]...), t.sections["matrix"]...) {
		if m, ok := row.(netArgs); ok && (m["error"] != nil || m["loss_pct"] == "N/A") {
			t.state = "partial"
			t.reason = "存在未测方向，请查看对应明细"
		}
	}
	if t.total == 0 {
		t.reason = "没有匹配的设备"
	}
	if report["truncated"] == true {
		t.reason = "设备数超过本次上限，请按节点分批检查"
	}
}
func (s *Server) auditTaskCall(name string, args netArgs) (any, bool) {
	n := &s.network
	n.mu.Lock()
	defer n.mu.Unlock()
	n.prune(time.Now())
	t := n.tasks[strArg(args, "task_id")]
	if t == nil || t.scheduled || t.owner != strArg(args, "_owner") {
		return netArgs{"state": "interrupted", "reason": "任务已过期、服务已重启或调用方不匹配"}, false
	}
	if name == "cancel_task" && t.end.IsZero() {
		t.state = "cancelling"
		t.cancel()
	}
	data := t.status()
	if name != "get_task_result" || t.sections == nil {
		return data, false
	}
	section := strArg(args, "section")
	if section == "" {
		section = "nodes"
	}
	items, ok := t.sections[section]
	if !ok {
		return netError("未知结果分区")
	}
	offset := intArg(args, "offset", 0)
	if offset < 0 || offset > len(items) {
		return netError("分页位置超出范围")
	}
	end := min(len(items), offset+clampInt(intArg(args, "limit", 10), 1, 50))
	data["section"] = section
	data["offset"] = offset
	data["count"] = len(items)
	data["items"] = append([]any{}, items[offset:end]...)
	if end < len(items) {
		data["next_offset"] = end
	}
	return data, false
}

type networkSpec struct {
	name, title, desc string
	fields            string
	required          []string
}

var networkSpecs = []networkSpec{
	{"get_task_status", "查看巡检进度", "按任务号恢复进度，含完成数、耗时和摘要。", "task_id", []string{"task_id"}},
	{"get_task_result", "查看巡检明细", "按分区和偏移量读取 nodes、anomalies、local、matrix 或 kb。", "task_id section offset:int limit:int", []string{"task_id"}},
	{"cancel_task", "取消巡检", "取消本次只读巡检，再查询状态确认。", "task_id", []string{"task_id"}},
	{"get_network_topology", "查看网络拓扑", "只读查看已管理设备与本机的连接、来源和观测时间。", "offset:int limit:int", nil},
	{"diagnose_connection", "诊断设备连接", "指定 source_id（默认 local）和 destination_id，或按设备名选择。不猜测未测路径。", "source_id destination_id source_name destination_name task_id", nil},
	{"get_network_history", "查看巡检历史", "读取本机脱敏报告和通知，node_id 可查看同路径历史及基线。", "node_id offset:int limit:int", nil},
	{"manage_network_monitor", "定期巡检设置", "默认查询。修改需明确确认，间隔 15 至 10080 分钟，静默时间为本机小时。", "enabled:bool interval_minutes:int quiet_start:int quiet_end:int confirm:bool", nil},
	{"clear_network_history", "清理巡检历史", "仅在确认后删除脱敏巡检记录和通知。", "confirm:bool", nil},
	{"search_knowledge_base", "查询排障知识", "在本机离线知识库和已保存的经验中搜索。", "query", []string{"query"}},
	{"remote_upgrade", "远端原位升级", "仅为指定 SSH 目标执行原位升级预览：默认 component=agent 走受保护 Agent 升级；传入 component=gnb|utc|align 可在远端（含 OpenWrt）安装/补齐 gnb 四件套、升级 utc 或按主应用清单拉齐子工具。本机外部 MCP 发起 Agent 预览后，已授权的 Desktop 会弹出原生确认窗口。等待用户点击，用 network_operation_id 查询核验结果，不要再次提交。禁止重装和重新认领。", "target port:int component channel operation_id confirm:bool", nil},
	{"verify_operation", "核验变更结果", "只读复测原目标，核对版本、身份或调优效果。OpenWrt 可另传 receipt_only=true 与 target 查设备回执，不能代替原身份核验。", "operation_id receipt_only:bool target port:int", []string{"operation_id"}},
	{"rollback_operation", "恢复变更", "核对当前状态与原快照后预览恢复，需再次确认。", "operation_id confirm:bool", []string{"operation_id"}},
}

func networkTool(name string) bool {
	for _, d := range networkSpecs {
		if d.name == name {
			return true
		}
	}
	return false
}
func networkDefinitions() []mcpToolDef {
	var defs []mcpToolDef
	for _, d := range networkSpecs {
		props := netArgs{}
		for _, field := range strings.Fields(d.fields) {
			key, typ, _ := strings.Cut(field, ":")
			props[key] = netArgs{"type": map[string]string{"int": "integer", "bool": "boolean", "": "string"}[typ]}
		}
		schema := netArgs{"type": "object", "properties": props, "additionalProperties": false}
		if len(d.required) > 0 {
			schema["required"] = d.required
		}
		defs = append(defs, mcpToolDef{Name: d.name, Title: d.title, Description: d.desc, InputSchema: schema})
	}
	return defs
}
func (s *Server) networkCall(name string, args netArgs) (any, bool) {
	switch name {
	case "cancel_task", "get_task_result", "get_task_status":
		return s.auditTaskCall(name, args)
	case "get_network_topology", "diagnose_connection":
		return s.connectionCall(name, args)
	case "get_network_history", "manage_network_monitor", "clear_network_history":
		return s.historyCall(name, args)
	case "remote_upgrade", "verify_operation", "rollback_operation":
		if name == "verify_operation" && args["receipt_only"] == true {
			return routerReceipt(args)
		}
		return s.operationCall(name, args)
	case "search_knowledge_base":
		q := strings.TrimSpace(strArg(args, "query"))
		if q == "" || len(q) > 500 {
			return netError("请输入简短的检索词")
		}
		return netArgs{"articles": searchLocalKBAndContributions(utils.LocalConfDir(), strings.Fields(q), 5)}, false
	}
	return netError(fmt.Sprintf("不支持 %s", name))
}
