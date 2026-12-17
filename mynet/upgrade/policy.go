package upgrade

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/shared/releasepolicy"
)

// Policy 静默升级策略配置（持久化于 $MYNET_HOME/conf/upgrade.json）。
type Policy struct {
	Enabled            bool   `json:"enabled"`
	Channel            string `json:"channel"`                  // stable | beta | dev
	Mode               string `json:"mode"`                     // silent | notify | manual
	CheckIntervalHours int    `json:"check_interval_hours"`     // 默认 6
	MaintenanceWindow  string `json:"maintenance_window"`       // 可选，如 "02:00-05:00"
	PinnedVersion      string `json:"pinned_version,omitempty"` // 非空时锁定版本，禁止自动升级
	RequireSignature   bool   `json:"require_signature"`        // 默认 true（强制 Ed25519 离线验签）
}

// Desktop beta packages override these defaults via -ldflags. Explicit policy wins.
var DefaultChannel = "stable"
var DefaultMode = "silent"

// DefaultPolicy 返回安全的默认静默升级策略。
func DefaultPolicy() Policy {
	return Policy{
		Enabled:            true,
		Channel:            DefaultChannel,
		Mode:               DefaultMode,
		CheckIntervalHours: 6,
		MaintenanceWindow:  "",
		PinnedVersion:      "",
		RequireSignature:   true,
	}
}

// Normalize 规范化字段并兜底非法值。
func (p *Policy) Normalize() {
	switch strings.ToLower(strings.TrimSpace(p.Channel)) {
	case "dev", "beta", "stable":
		p.Channel = strings.ToLower(strings.TrimSpace(p.Channel))
	default:
		p.Channel = "stable"
	}
	switch strings.ToLower(strings.TrimSpace(p.Mode)) {
	case "silent", "notify", "manual":
		p.Mode = strings.ToLower(strings.TrimSpace(p.Mode))
	default:
		p.Mode = "silent"
	}
	if p.CheckIntervalHours < 1 {
		p.CheckIntervalHours = 6
	}
	if p.CheckIntervalHours > 168 {
		p.CheckIntervalHours = 168
	}
	p.MaintenanceWindow = strings.TrimSpace(p.MaintenanceWindow)
	p.PinnedVersion = strings.TrimSpace(p.PinnedVersion)
}

// LoadPolicy 从 confDir/upgrade.json 加载策略；文件不存在时返回默认值。
func LoadPolicy(confDir string) (Policy, error) {
	p := DefaultPolicy()
	path := filepath.Join(confDir, "upgrade.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return p, nil
		}
		return p, err
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return DefaultPolicy(), fmt.Errorf("解析 %s 失败: %w", path, err)
	}
	p.Normalize()
	return p, nil
}

// SavePolicy 原子写入 confDir/upgrade.json。
func SavePolicy(confDir string, p Policy) error {
	p.Normalize()
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	path := filepath.Join(confDir, "upgrade.json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ChannelAllows 判断订阅渠道是否允许接收某产物的发布渠道。
// stable 只收 stable；beta 收 stable+beta；dev 收全渠道。
func ChannelAllows(subChannel, artifactChannel string) bool {
	return releasepolicy.ChannelAllows(subChannel, artifactChannel)
}

// InRolloutBucket 基于 (nodeID, version) 的确定性灰度分桶（0..99）。
// percent <= 0 恒 false；percent >= 100 恒 true。
func InRolloutBucket(nodeID, version string, percent int) bool {
	if percent <= 0 {
		return false
	}
	if percent >= 100 {
		return true
	}
	h := sha256.Sum256([]byte(strings.TrimSpace(nodeID) + ":" + strings.TrimSpace(version)))
	bucket := int(binary.BigEndian.Uint32(h[:4]) % 100)
	return bucket < percent
}

// InMaintenanceWindow 检查给定时间是否在维护窗口内（格式 "HH:MM-HH:MM"）。
// 空窗口表示随时允许；支持跨午夜窗口如 "23:00-04:00"。
func InMaintenanceWindow(now time.Time, window string) bool {
	w := strings.TrimSpace(window)
	if w == "" {
		return true
	}
	parts := strings.Split(w, "-")
	if len(parts) != 2 {
		return true // 格式异常时不静默永久卡死，退回允许
	}
	startMin, ok1 := parseHHMM(parts[0])
	endMin, ok2 := parseHHMM(parts[1])
	if !ok1 || !ok2 {
		return true
	}
	cur := now.Hour()*60 + now.Minute()
	if startMin == endMin {
		return true
	}
	if startMin < endMin {
		return cur >= startMin && cur < endMin
	}
	// 跨午夜（例如 23:00-04:00）
	return cur >= startMin || cur < endMin
}

func parseHHMM(s string) (int, bool) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 2 {
		return 0, false
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

// CandidateRequest 候选版本筛选条件。
type CandidateRequest struct {
	Product        string
	Component      Component
	Platform       string
	OpenWrtSeries  string // 可选：OpenWrt 系列（如 "25.12"），GNB 选包优先命中 -owrt<series>
	CurrentVersion string
	TargetVersion  string // 可选：主应用 manifest / bundle 锁定的目标版本（用于拉齐子工具）
	ForceReinstall bool   // 为 true 时允许同版本重装/补齐缺件
	Channel        string
	NodeID         string
	PinnedVersion  string
	IsBlocked      func(comp Component, version string) bool
}

func artifactMatchesOpenWrtSeries(a *Artifact, series string) bool {
	if series == "" {
		return false
	}
	tag := "-owrt" + series
	return strings.Contains(strings.ToLower(a.Version), tag) || strings.Contains(strings.ToLower(a.Filename), tag)
}

func artifactMatchesTargetVersion(a *Artifact, target string) bool {
	want := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(target)), "v")
	if want == "" {
		return true
	}
	got := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(a.Version)), "v")
	if got == want {
		return true
	}
	// 兼容 OpenWrt 后缀（如目标 1.6.9 命中 1.6.9-owrt25.12 或 1.6.9-dev-owrt25.12）
	return strings.HasPrefix(got, want+"-")
}

// SelectCandidate 按安全策略（渠道/熔断/防降级/拉黑/灰度/归档类型/OpenWrt系列）挑选唯一最高合规版本。
// 若无合规升级目标，返回 nil 与人类可读原因。
func SelectCandidate(all []Artifact, req CandidateRequest) (*Artifact, string) {
	if strings.TrimSpace(req.PinnedVersion) != "" && strings.TrimSpace(req.TargetVersion) == "" {
		return nil, fmt.Sprintf("版本已锁定于 %s", req.PinnedVersion)
	}
	// 当 OpenWrt 宿主机指定了 SDK 系列（如 25.12）且索引中存在对应 -owrt25.12 的 GNB 包时，
	// 仅在该系列中选包，避免把 23.05/24.10 包误装到 25.12 musl 设备上。
	preferSeries := ""
	if req.Component == ComponentGNB && strings.HasPrefix(req.Platform, "openwrt/") && strings.TrimSpace(req.OpenWrtSeries) != "" {
		for i := range all {
			a := &all[i]
			if (req.Product == "" || a.Product == req.Product) &&
				a.Component == req.Component &&
				a.Platform == req.Platform &&
				ChannelAllows(req.Channel, a.Channel) &&
				artifactMatchesOpenWrtSeries(a, req.OpenWrtSeries) {
				preferSeries = strings.TrimSpace(req.OpenWrtSeries)
				break
			}
		}
	}

	var best *Artifact
	var skipReason string
	matchedPlatformChannel := false
	for i := range all {
		a := &all[i]
		if req.Product != "" && a.Product != req.Product {
			continue
		}
		if a.Component != req.Component || a.Platform != req.Platform {
			continue
		}
		// 静默自更新只接受 archive（tgz/zip），绝不拿 installer（pkg/exe/ipk/apk）覆盖二进制
		if a.Kind == "installer" || a.Kind == "apk" || (a.Kind == "" && (a.IsInstaller() || strings.EqualFold(a.Ext, "apk"))) {
			continue
		}
		if a.Paused {
			skipReason = fmt.Sprintf("版本 %s 已触发服务端熔断暂停", a.Version)
			continue
		}
		if !ChannelAllows(req.Channel, a.Channel) {
			continue
		}
		if preferSeries != "" && !artifactMatchesOpenWrtSeries(a, preferSeries) {
			continue
		}
		if req.TargetVersion != "" && !artifactMatchesTargetVersion(a, req.TargetVersion) {
			continue
		}
		matchedPlatformChannel = true
		if !req.ForceReinstall && req.TargetVersion == "" && CompareVersions(a.Version, req.CurrentVersion) <= 0 {
			continue
		}
		if req.IsBlocked != nil && req.IsBlocked(req.Component, a.Version) {
			skipReason = fmt.Sprintf("版本 %s 曾升级失败并自动回滚，已拉黑跳过", a.Version)
			continue
		}
		if !req.ForceReinstall && a.MinVersion != "" && req.CurrentVersion != "" && req.CurrentVersion != "dev" {
			if CompareVersions(req.CurrentVersion, a.MinVersion) < 0 {
				skipReason = fmt.Sprintf("版本 %s 要求当前版本 >= %s", a.Version, a.MinVersion)
				continue
			}
		}
		rollout := a.RolloutPercent
		if rollout == 0 && a.Channel == "" {
			rollout = 100 // 兼容旧索引未传 rollout_percent
		}
		if !InRolloutBucket(req.NodeID, a.Version, rollout) {
			skipReason = fmt.Sprintf("版本 %s 当前灰度 %d%%，本节点暂未命中", a.Version, rollout)
			continue
		}
		if best == nil || CompareVersions(a.Version, best.Version) > 0 {
			best = a
		}
	}
	if best == nil {
		if skipReason != "" {
			return nil, skipReason
		}
		if !matchedPlatformChannel {
			if req.TargetVersion != "" {
				return nil, fmt.Sprintf("当前渠道未找到匹配目标版本 %s 的产物", req.TargetVersion)
			}
			return nil, "当前渠道无可用产物"
		}
		return nil, "已是最新"
	}
	return best, ""
}
