package upgrade

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const (
	pendingFileName   = "upgrade_pending.json"
	blocklistFileName = "upgrade_blocklist.json"
	statusFileName    = "upgrade_status.json"

	DefaultWatchdogDeadlineSec = 90
	DefaultMaxBootAttempts     = 3
)

// PendingUpgrade 记录一次尚未提交（committed）的升级状态，用于重启后看门狗自动回滚。
type PendingUpgrade struct {
	Stage            string             `json:"stage,omitempty"`
	Managed          bool               `json:"managed,omitempty"`
	Missing          []string           `json:"missing,omitempty"`
	SnapshotComplete bool               `json:"snapshot_complete,omitempty"`
	Component        Component          `json:"component"`
	FromVersion      string             `json:"from_version"`
	ToVersion        string             `json:"to_version"`
	BinDir           string             `json:"bin_dir"`
	BackupDir        string             `json:"backup_dir"`
	Files            []string           `json:"files"`
	ExtraFiles       []ExtraBackupEntry `json:"extra_files,omitempty"`
	StartedAt        int64              `json:"started_at"`
	DeadlineSec      int64              `json:"deadline_sec"`
	BootAttempts     int                `json:"boot_attempts"`
	MaxAttempts      int                `json:"max_attempts"`
}

// BlockedVersion 曾升级失败并触发自动回滚的版本记录（防止升级死循环）。
type BlockedVersion struct {
	Version  string `json:"version"`
	Reason   string `json:"reason"`
	FailedAt int64  `json:"failed_at"`
}

// Blocklist 持久化于 $MYNET_HOME/state/upgrade_blocklist.json。
type Blocklist struct {
	Blocked map[string][]BlockedVersion `json:"blocked"`
}

// ComponentStatus 记录单个组件的最新检查/升级状态，明确区分无更新、未安装、无渠道产物、升级源异常与升级失败。
type ComponentStatus struct {
	Component        string `json:"component"`
	Product          string `json:"product,omitempty"`
	State            string `json:"state"` // up_to_date | update_available | not_installed | no_channel_artifact | source_error | upgrade_failed | agent_queued | installed | blocked
	CurrentVersion   string `json:"current_version,omitempty"`
	AvailableVersion string `json:"available_version,omitempty"`
	Message          string `json:"message,omitempty"`
	Error            string `json:"error,omitempty"`
}

// StatusRecord 持久化于 $MYNET_HOME/state/upgrade_status.json，供 Local API / UI 展示。
type StatusRecord struct {
	LastCheckAt      int64                      `json:"last_check_at"`
	LastResult       string                     `json:"last_result"`
	LastError        string                     `json:"last_error,omitempty"`
	CurrentVersion   string                     `json:"current_version,omitempty"`
	AvailableVersion string                     `json:"available_version,omitempty"`
	AgentProduct     string                     `json:"agent_product,omitempty"`
	Pending          *PendingUpgrade            `json:"pending,omitempty"`
	Components       map[string]string          `json:"components,omitempty"`
	ComponentStates  map[string]ComponentStatus `json:"component_states,omitempty"`
}

// BeginPending 在替换二进制前保存回滚快照并原子写入 upgrade_pending.json。
func BeginPending(stateDir string, p PendingUpgrade) (PendingUpgrade, error) {
	if prev, err := LoadPending(stateDir); err != nil {
		return p, err
	} else if prev != nil {
		return p, fmt.Errorf("pending upgrade: %s %s", prev.Component, prev.ToVersion)
	}
	if p.DeadlineSec <= 0 {
		p.DeadlineSec = DefaultWatchdogDeadlineSec
	}
	if p.MaxAttempts <= 0 {
		p.MaxAttempts = DefaultMaxBootAttempts
	}
	if p.StartedAt <= 0 {
		p.StartedAt = time.Now().Unix()
	}
	if p.BackupDir == "" {
		p.BackupDir = filepath.Join(stateDir, "rollback", fmt.Sprintf("%s-%d", p.Component, p.StartedAt))
	}
	if err := os.MkdirAll(p.BackupDir, 0o700); err != nil {
		return p, fmt.Errorf("watchdog: 创建回滚目录失败: %w", err)
	}
	// 复制现有二进制到独立回滚目录（跨重启动/重启后依旧存在）
	for _, name := range p.Files {
		src := filepath.Join(p.BinDir, name)
		if _, err := os.Stat(src); err != nil {
			if os.IsNotExist(err) {
				p.Missing = append(p.Missing, name)
				continue
			}
			return p, fmt.Errorf("watchdog: 检查旧二进制 %s: %w", name, err)
		}
		if err := copyFileAtomic(src, filepath.Join(p.BackupDir, name), 0o755); err != nil {
			return p, fmt.Errorf("watchdog: 备份 %s 到回滚目录: %w", name, err)
		}
	}
	if len(p.ExtraFiles) > 0 {
		backedUp, err := backupExtraEntries(p.BackupDir, p.ExtraFiles)
		if err != nil {
			return p, err
		}
		p.ExtraFiles = backedUp
	}
	p.SnapshotComplete = true
	if err := writeJSONAtomic(filepath.Join(stateDir, pendingFileName), p); err != nil {
		return p, fmt.Errorf("watchdog: 写 pending 状态失败: %w", err)
	}
	return p, nil
}

// LoadPending 读取当前待确认的升级记录；不存在时返回 nil, nil。
func LoadPending(stateDir string) (*PendingUpgrade, error) {
	raw, err := os.ReadFile(filepath.Join(stateDir, pendingFileName))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var p PendingUpgrade
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// RecordBootAttempt 在 mynetd 启动时调用：递增重启次数并校验是否超限或超时。
// 返回 rolledBack=true 表示已自动恢复旧版二进制并拉黑故障版本，调用方应立即重启旧服务。
func RecordBootAttempt(stateDir string, now time.Time) (rolledBack bool, reason string, err error) {
	p, err := LoadPending(stateDir)
	if err != nil || p == nil {
		return false, "", err
	}
	if p.Managed {
		return false, "", nil
	}
	p.BootAttempts++
	deadline := p.StartedAt + p.DeadlineSec
	if p.BootAttempts > p.MaxAttempts {
		reason = fmt.Sprintf("升级后连续启动失败 %d 次（上限 %d），自动回滚到 %s", p.BootAttempts, p.MaxAttempts, p.FromVersion)
		if rbErr := RollbackPending(stateDir, reason); rbErr != nil {
			return false, reason, rbErr
		}
		return true, reason, nil
	}
	if now.Unix() > deadline {
		reason = fmt.Sprintf("升级后 %ds 内未通过健康确认，自动回滚到 %s", p.DeadlineSec, p.FromVersion)
		if rbErr := RollbackPending(stateDir, reason); rbErr != nil {
			return false, reason, rbErr
		}
		return true, reason, nil
	}
	if err := writeJSONAtomic(filepath.Join(stateDir, pendingFileName), p); err != nil {
		return false, "", err
	}
	return false, "", nil
}

// CommitPending 确认新版本健康稳定运行：清理 pending 状态与回滚备份目录。
func CommitPending(stateDir string) (*PendingUpgrade, error) { return commitPending(stateDir, false) }
func commitPending(stateDir string, managed bool) (*PendingUpgrade, error) {
	p, err := LoadPending(stateDir)
	if err != nil || p == nil {
		return nil, err
	}
	if p.Managed != managed {
		return nil, nil
	}
	if err := os.Remove(filepath.Join(stateDir, pendingFileName)); err != nil {
		return nil, err
	}
	if p.BackupDir != "" {
		_ = os.RemoveAll(p.BackupDir)
	}
	return p, nil
}

// RollbackPending 从 BackupDir 原子恢复旧版本二进制，拉黑故障版本，并清理 pending 文件。
func RollbackPending(stateDir, reason string) error {
	p, err := LoadPending(stateDir)
	if err != nil {
		return err
	}
	if p == nil {
		return nil
	}
	// 先验证整组备份，避免恢复一半才发现另一半缺失。
	if p.SnapshotComplete {
		for _, name := range p.Files {
			if slices.Contains(p.Missing, name) {
				continue
			}
			st, err := os.Stat(filepath.Join(p.BackupDir, name))
			if err != nil {
				return err
			}
			if !st.Mode().IsRegular() {
				return fmt.Errorf("invalid backup: %s", name)
			}
		}
	}
	var firstErr error
	for _, name := range p.Files {
		bak := filepath.Join(p.BackupDir, name)
		dst := filepath.Join(p.BinDir, name)
		if _, err := os.Stat(bak); err != nil {
			if os.IsNotExist(err) && (!p.SnapshotComplete || slices.Contains(p.Missing, name)) {
				// 升级前不存在该文件：回滚时移除新引入文件
				if e := os.Remove(dst); e != nil && !os.IsNotExist(e) && firstErr == nil {
					firstErr = e
				}
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := replaceSingleFileSafe(bak, dst); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("恢复 %s: %w", name, err)
		}
	}
	if len(p.ExtraFiles) > 0 {
		if err := restoreExtraEntries(p.BackupDir, p.ExtraFiles); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if firstErr != nil {
		return firstErr
	}
	if err := AddBlocked(stateDir, p.Component, p.ToVersion, reason); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(stateDir, pendingFileName)); err != nil {
		return err
	}
	if p.BackupDir != "" {
		_ = os.RemoveAll(p.BackupDir)
	}
	return nil
}

// LoadBlocklist 加载升级黑名单。
func LoadBlocklist(stateDir string) (Blocklist, error) {
	bl := Blocklist{Blocked: map[string][]BlockedVersion{}}
	raw, err := os.ReadFile(filepath.Join(stateDir, blocklistFileName))
	if err != nil {
		if os.IsNotExist(err) {
			return bl, nil
		}
		return bl, err
	}
	if err := json.Unmarshal(raw, &bl); err != nil {
		return Blocklist{Blocked: map[string][]BlockedVersion{}}, err
	}
	if bl.Blocked == nil {
		bl.Blocked = map[string][]BlockedVersion{}
	}
	return bl, nil
}

// IsBlocked 判断某组件的指定版本是否因历史失败被拉黑。
func IsBlocked(stateDir string, comp Component, version string) bool {
	bl, err := LoadBlocklist(stateDir)
	if err != nil {
		return false
	}
	for _, item := range bl.Blocked[string(comp)] {
		if item.Version == version {
			return true
		}
	}
	return false
}

// AddBlocked 将故障版本写入持久化黑名单，防止重复下载同一坏包进入死循环。
func AddBlocked(stateDir string, comp Component, version, reason string) error {
	if version == "" {
		return nil
	}
	bl, _ := LoadBlocklist(stateDir)
	key := string(comp)
	for _, item := range bl.Blocked[key] {
		if item.Version == version {
			return nil
		}
	}
	bl.Blocked[key] = append(bl.Blocked[key], BlockedVersion{
		Version:  version,
		Reason:   reason,
		FailedAt: time.Now().Unix(),
	})
	return writeJSONAtomic(filepath.Join(stateDir, blocklistFileName), bl)
}

// LoadStatus 读取升级巡检状态快照。
func LoadStatus(stateDir string) StatusRecord {
	var rec StatusRecord
	raw, err := os.ReadFile(filepath.Join(stateDir, statusFileName))
	if err == nil {
		_ = json.Unmarshal(raw, &rec)
	}
	rec.Pending = nil
	if p, err := LoadPending(stateDir); err == nil && p != nil {
		rec.Pending = p
	}
	return rec
}

// SaveStatus 原子保存升级巡检状态快照。
func SaveStatus(stateDir string, rec StatusRecord) error {
	rec.Pending = nil
	return writeJSONAtomic(filepath.Join(stateDir, statusFileName), rec)
}

func copyFileAtomic(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// replaceSingleFileSafe 支持 Windows 运行中 .exe 改名替换与 Unix 原子替换。
func replaceSingleFileSafe(src, dst string) error {
	tmp := filepath.Join(filepath.Dir(dst), "."+filepath.Base(dst)+".new")
	if err := copyFileAtomic(src, tmp, 0o755); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		// Windows 上覆盖运行中 .exe 会失败，先把旧文件改名 .old 再落位新文件
		oldPath := dst + ".old"
		_ = os.Remove(oldPath)
		if renErr := os.Rename(dst, oldPath); renErr == nil {
			if err2 := os.Rename(tmp, dst); err2 == nil {
				return nil
			}
			_ = os.Rename(oldPath, dst)
		}
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// CleanupStaleOldBinaries 启动时清理上次 Windows 改名替换遗留的 *.old 文件。
func CleanupStaleOldBinaries(binDir string) {
	ents, err := os.ReadDir(binDir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".old" {
			_ = os.Remove(filepath.Join(binDir, e.Name()))
		}
	}
}

func writeJSONAtomic(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	f, err := os.CreateTemp(filepath.Dir(path), ".upgrade-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
