package localapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/shared/utils"
)

// Persist only pseudonymous path samples and aggregate counts. Never save tool inputs or logs.
type pathSample struct {
	Key      string  `json:"path"`
	Latency  float64 `json:"avg_ms"`
	Loss     float64 `json:"loss_pct"`
	Measured bool    `json:"measured"`
	Status   string  `json:"status"`
}
type auditRecord struct {
	At        time.Time      `json:"at"`
	Summary   map[string]int `json:"summary"`
	Paths     []pathSample   `json:"paths,omitempty"`
	Notice    string         `json:"notice,omitempty"`
	Scheduled bool           `json:"scheduled"`
}
type monitorPolicy struct {
	Enabled bool `json:"enabled"`
	Minutes int  `json:"interval_minutes"`
	Start   int  `json:"quiet_start"`
	End     int  `json:"quiet_end"`
}
type networkHistory struct {
	Policy    monitorPolicy
	Records   []auditRecord
	Next      time.Time
	LastAlert string
	Salt      string
}

func historyFile() string { return filepath.Join(utils.StateDir(), "network-history.json") }
func (n *networkService) load() {
	n.loadHistory(true)
}

func (n *networkService) loadHistory(persistPrune bool) {
	if !n.loaded {
		n.loaded = true
		n.history.Policy.Minutes = 60
		if raw, e := os.ReadFile(historyFile()); e == nil {
			var h networkHistory
			if json.Unmarshal(raw, &h) == nil && h.Policy.Minutes >= 15 && h.Policy.Minutes <= 10080 {
				n.history = h
			}
		}
		if n.history.Salt == "" {
			n.history.Salt = networkID()
		}
	}
	records := n.history.Records
	for len(records) > 0 && time.Since(records[0].At) > 30*24*time.Hour {
		records = records[1:]
	}
	if len(records) > 200 {
		records = records[len(records)-200:]
	}
	if len(records) != len(n.history.Records) {
		n.history.Records = records
		if persistPrune {
			_ = n.save()
		}
	}
}
func (n *networkService) save() error {
	file := historyFile()
	if e := os.MkdirAll(filepath.Dir(file), 0700); e != nil {
		return e
	}
	raw, e := json.Marshal(n.history)
	if e != nil {
		return e
	}
	return writeAtomicFile0600(file, raw)
}
func (h *networkHistory) path(id string, count int) string {
	_, local := utils.ActiveNodeInfo()
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s/%s/%s/%d", h.Salt, local, id, count))))[:24]
}
func (p monitorPolicy) quiet(hour int) bool {
	if p.Start > p.End {
		return hour >= p.Start || hour < p.End
	}
	return hour >= p.Start && hour < p.End
}
func (n *networkService) record(report netArgs, scheduled bool) {
	n.historyMu.Lock()
	defer n.historyMu.Unlock()
	n.loadHistory(false)
	h := &n.history
	nodes, _ := report["nodes"].([]auditNodeReport)
	matrix, _ := report["latency_matrix"].(netArgs)
	rows, _ := matrix["local_to_nodes"].([]netArgs)
	limits, _ := report["limits"].(netArgs)
	summary, _ := report["summary"].(map[string]int)
	rec := auditRecord{At: time.Now().UTC(), Summary: summary, Scheduled: scheduled}
	var problems []string
	for i, v := range nodes {
		if v.NodeID == "" || i >= len(rows) {
			continue
		}
		avg, ok := rows[i]["avg_ms"].(float64)
		loss, valid := rows[i]["loss_pct"].(float64)
		key := h.path(v.NodeID, intArg(limits, "ping_count", defaultAuditPingCount))
		rec.Paths = append(rec.Paths, pathSample{key, avg, loss, ok && valid, v.Status})
		if v.Status != "healthy" {
			problems = append(problems, key+":"+v.Status)
		}
	}
	if scheduled && h.Policy.Enabled {
		sort.Strings(problems)
		sig := strings.Join(problems, ",")
		if len(nodes) == 0 {
			sig = "no_data"
		}
		if sig == "" {
			h.LastAlert = ""
		} else if sig != h.LastAlert && !h.Policy.quiet(time.Now().Hour()) {
			h.LastAlert = sig
			rec.Notice = fmt.Sprintf("定期巡检发现 %d 台设备异常，请查看巡检报告", len(problems))
			if len(nodes) == 0 {
				rec.Notice = "定期巡检未找到可测设备"
			}
		}
	}
	h.Records = append(h.Records, rec)
	n.loadHistory(false)
	_ = n.save()
}
func (s *Server) historyCall(name string, args netArgs) (any, bool) {
	n := &s.network
	n.historyMu.Lock()
	defer n.historyMu.Unlock()
	n.load()
	h := &n.history
	if name == "get_network_history" {
		id := strArg(args, "node_id")
		key := h.path(id, defaultAuditPingCount)
		var samples []pathSample
		list := []netArgs{}
		for i := len(h.Records) - 1; i >= 0; i-- {
			r := h.Records[i]
			item := netArgs{"at": r.At, "summary": r.Summary, "scheduled": r.Scheduled, "notice": r.Notice}
			if id != "" {
				for _, v := range r.Paths {
					if v.Key == key {
						item["sample"] = v
						if v.Measured {
							samples = append(samples, v)
						}
						break
					}
				}
				if item["sample"] == nil {
					continue
				}
			}
			list = append(list, item)
		}
		data := networkPage(list, args)
		data["policy"] = h.Policy
		data["next_run"] = h.Next
		if id != "" {
			data["comparison"] = "同路径有效样本不足 3 次"
			if len(samples) >= 3 {
				var avg, loss float64
				for _, v := range samples[1:] {
					avg += v.Latency
					loss += v.Loss
				}
				avg /= float64(len(samples) - 1)
				loss /= float64(len(samples) - 1)
				data["comparison"] = netArgs{"prior_samples": len(samples) - 1, "baseline_ms": round1(avg), "delta_ms": round1(samples[0].Latency - avg), "baseline_loss_pct": round1(loss), "delta_loss_points": round1(samples[0].Loss - loss)}
			}
		}
		return data, false
	}
	before := *h
	if name == "clear_network_history" {
		if args["confirm"] != true {
			return netArgs{"dry_run": true, "count": len(h.Records), "message": "确认删除本机巡检历史和通知。"}, false
		}
		h.Records = nil
		h.LastAlert = ""
		h.Salt = networkID()
	} else {
		enabled, ok := args["enabled"].(bool)
		if !ok {
			return netArgs{"policy": h.Policy, "next_run": h.Next}, false
		}
		p := monitorPolicy{enabled, intArg(args, "interval_minutes", h.Policy.Minutes), intArg(args, "quiet_start", h.Policy.Start), intArg(args, "quiet_end", h.Policy.End)}
		if p.Minutes < 15 || p.Minutes > 10080 || p.Start < 0 || p.Start > 23 || p.End < 0 || p.End > 23 {
			return netError("巡检间隔应为 15 至 10080 分钟，静默小时应为 0 至 23")
		}
		if args["confirm"] != true {
			return netArgs{"dry_run": true, "policy": p, "message": "确认修改本机定期只读巡检设置。"}, false
		}
		h.Policy = p
		h.Next = time.Time{}
		if enabled {
			h.Next = time.Now().Add(time.Duration(p.Minutes) * time.Minute)
		}
	}
	if n.save() != nil {
		*h = before
		return netError("无法保存巡检设置")
	}
	if !h.Policy.Enabled {
		n.mu.Lock()
		defer n.mu.Unlock()
		for _, t := range n.tasks {
			if t.scheduled {
				t.cancel()
			}
		}
	}
	return netArgs{"success": true, "policy": h.Policy, "next_run": h.Next}, false
}
func (s *Server) startNetworkMonitor() {
	ctx, cancel := context.WithCancel(context.Background())
	n := &s.network
	n.mu.Lock()
	n.stop = cancel
	n.workers.Add(1)
	n.mu.Unlock()
	go func() {
		defer n.workers.Done()
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				s.monitorTick(now)
			}
		}
	}()
}
func (s *Server) monitorTick(now time.Time) {
	n := &s.network
	n.mu.Lock()
	n.prune(now)
	n.mu.Unlock()
	n.historyMu.Lock()
	n.load()
	h := &n.history
	due := h.Policy.Enabled && !now.Before(h.Next)
	if due {
		h.Next = now.Add(time.Duration(h.Policy.Minutes) * time.Minute)
		_ = n.save()
	}
	n.historyMu.Unlock()
	if due {
		s.launchAudit(netArgs{"include_offline": true}, true)
	}
}
func networkPage(rows []netArgs, args netArgs) netArgs {
	offset := clampInt(intArg(args, "offset", 0), 0, len(rows))
	end := min(len(rows), offset+clampInt(intArg(args, "limit", 20), 1, 50))
	result := netArgs{"items": rows[offset:end], "count": len(rows), "offset": offset}
	if end < len(rows) {
		result["next_offset"] = end
	}
	return result
}
