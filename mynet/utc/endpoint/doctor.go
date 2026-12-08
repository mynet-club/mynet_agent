package endpoint

import (
	"fmt"
	"os"
	"strings"
)

// DoctorCheck represents a single read-only UTC health assertion.
type DoctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // "ok", "warn", "error"
	Detail string `json:"detail"`
}

// DoctorReport aggregates all UTC endpoint diagnostics for `mynet utc doctor`.
type DoctorReport struct {
	Healthy bool          `json:"healthy"`
	Checks  []DoctorCheck `json:"checks"`
}

// RunDoctor performs read-only diagnostics on utcd.conf, state_dir, GNB
// udp_target alignment, and edge_candidates without mutating runtime state.
func RunDoctor(utcdConfPath, myNetHome string) DoctorReport {
	report := DoctorReport{Healthy: true}
	add := func(name, status, detail string) {
		if status == "error" {
			report.Healthy = false
		}
		report.Checks = append(report.Checks, DoctorCheck{
			Name:   name,
			Status: status,
			Detail: detail,
		})
	}

	summary, err := ParseConfig(utcdConfPath)
	if err != nil {
		add("utcd_conf", "error", fmt.Sprintf("无法解析 %s: %v", utcdConfPath, err))
		return report
	}
	add("utcd_conf", "ok", fmt.Sprintf("config_version=%d peers=%d", summary.ConfigVersion, len(summary.Peers)))

	// 1. state_dir existence & permissions (catches OpenWrt tmpfs reboot wipe)
	if summary.StateDir == "" {
		add("state_dir", "error", "utcd.conf 缺少 state_dir")
	} else if info, err := os.Stat(summary.StateDir); err != nil {
		add("state_dir", "error", fmt.Sprintf("state_dir 不存在或不可访问 (%s): %v", summary.StateDir, err))
	} else if !info.IsDir() {
		add("state_dir", "error", fmt.Sprintf("state_dir 不是目录: %s", summary.StateDir))
	} else if perm := info.Mode().Perm(); perm&0o077 != 0 {
		add("state_dir", "warn", fmt.Sprintf("%s 权限过宽 (%04o)，建议 0700", summary.StateDir, perm))
	} else {
		add("state_dir", "ok", fmt.Sprintf("%s (%04o)", summary.StateDir, perm))
	}

	// 2. edge_candidates check
	if len(summary.EdgeCandidates) == 0 {
		add("edge_candidates", "error", "未配置 edge_candidates，utcd 无法连接控制面")
	} else {
		add("edge_candidates", "ok", strings.Join(summary.EdgeCandidates, ", "))
	}

	// 3. udp_target vs local GNB listen port check (catches udp_source_matches drops)
	expectedTarget := ResolveLocalGNBUDPTarget(myNetHome)
	var mismatched []string
	for _, peer := range summary.Peers {
		if strings.EqualFold(peer.Protocol, "wg") {
			continue
		}
		if peer.UDPTarget != expectedTarget {
			mismatched = append(mismatched, fmt.Sprintf("%s(%s!=%s)", peer.Name, peer.UDPTarget, expectedTarget))
		}
	}
	if len(mismatched) > 0 {
		add("udp_target_alignment", "error", "GNB udp_target 与本地 node.conf listen 不一致: "+strings.Join(mismatched, ", "))
	} else {
		add("udp_target_alignment", "ok", fmt.Sprintf("全部 GNB peer udp_target 已对齐 %s", expectedTarget))
	}

	return report
}
