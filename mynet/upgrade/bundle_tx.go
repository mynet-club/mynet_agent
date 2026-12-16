package upgrade

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// ExtraBackupEntry 记录除 BinDir 外需要纳入原子事务备份/回滚的额外路径（文件或目录，如 tips-kb、release-manifest、desktop_shell）。
type ExtraBackupEntry struct {
	Path      string `json:"path"`
	RelBackup string `json:"rel_backup"`
	IsDir     bool   `json:"is_dir,omitempty"`
	Missing   bool   `json:"missing,omitempty"`
}

// DesktopBundleOptions 全组件整包事务升级参数。
type DesktopBundleOptions struct {
	StateDir          string
	BinDir            string
	PrefixDir         string
	ConfLocalDir      string
	DesktopShellPath  string // 可选：如 /Applications/MyNet Desktop.app 或 C:\Program Files\MyNet\mynet-desktop.exe
	FromVersion       string
	ToVersion         string
	InstallerPath     string
	InstallerSHA256   string
	InstallerSig      string
	TrustedPublicKeys []string
	// RunInstaller 执行整包安装器（如 macOS installer -pkg 或 Windows 静默安装器）。
	RunInstaller func(installerPath string) error
	// VerifyAligned 安装完成后校验全组件对齐（返回 nil 表示 manifest_aligned=true）。
	VerifyAligned func() error
}

// DefaultFullComponentFiles 返回 BinDir 下需要纳入全组件快照的二进制文件名列表。
func DefaultFullComponentFiles(plat string) []string {
	names := []string{"mynet", "mynetd", "mynet_tray", "gnb", "gnb_ctl", "gnb_crypto", "gnb_es", "utcd"}
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, platformBinName(n, plat))
	}
	return out
}

// DefaultBundleExtraPaths 返回 BinDir 之外需要纳入全组件事务备份的路径。
func DefaultBundleExtraPaths(prefixDir, confLocalDir, desktopShellPath string) []string {
	var paths []string
	if strings.TrimSpace(prefixDir) != "" {
		paths = append(paths,
			filepath.Join(prefixDir, "share", "tips-kb.json"),
			filepath.Join(prefixDir, "share", "release-manifest.json"),
			filepath.Join(prefixDir, "share", "release-manifest.json.sig"),
		)
	}
	if strings.TrimSpace(confLocalDir) != "" {
		paths = append(paths, filepath.Join(confLocalDir, "tips_kb.json"))
	}
	if strings.TrimSpace(desktopShellPath) != "" {
		paths = append(paths, desktopShellPath)
	}
	return paths
}

// ApplyDesktopBundle 执行 Desktop 全组件整包事务升级：
//  1. 校验安装包 SHA-256 与 Ed25519 签名（若提供签名则强制验签）；
//  2. 快照备份全部组件（mynet/mynetd/mynet_tray/gnb*/utcd/tips-kb/release-manifest/desktop_shell）到 PendingUpgrade；
//  3. 执行 RunInstaller；
//  4. 执行 VerifyAligned（确认 manifest_aligned=true）；
//  5. 任一步失败均自动执行 RollbackPending 全量恢复并拉黑故障版本，绝不留半套状态。
func ApplyDesktopBundle(opts DesktopBundleOptions) error {
	if opts.StateDir == "" || opts.BinDir == "" {
		return fmt.Errorf("bundle_tx: stateDir and binDir are required")
	}
	if opts.RunInstaller == nil {
		return fmt.Errorf("bundle_tx: RunInstaller callback is required")
	}
	if opts.InstallerPath == "" {
		return fmt.Errorf("bundle_tx: installer path is required")
	}
	// 1. 校验安装包完整性与签名
	actualSHA, err := fileSHA256Hex(opts.InstallerPath)
	if err != nil {
		return fmt.Errorf("bundle_tx: 读取安装包失败: %w", err)
	}
	if want := strings.ToLower(strings.TrimSpace(opts.InstallerSHA256)); want != "" && actualSHA != want {
		return fmt.Errorf("bundle_tx: 安装包 sha256 不匹配: got %s, want %s", actualSHA, want)
	}
	if sig := strings.TrimSpace(opts.InstallerSig); sig != "" {
		raw, err := os.ReadFile(opts.InstallerPath)
		if err != nil {
			return fmt.Errorf("bundle_tx: 读取安装包验签失败: %w", err)
		}
		pubs := opts.TrustedPublicKeys
		if len(pubs) == 0 {
			pubs = TrustedReleasePublicKeys
		}
		if err := VerifyFileBytesSignature(sig, raw, pubs); err != nil {
			return fmt.Errorf("bundle_tx: 安装包 Ed25519 验签失败: %w", err)
		}
	}

	// 2. 快照全组件
	extraPaths := DefaultBundleExtraPaths(opts.PrefixDir, opts.ConfLocalDir, opts.DesktopShellPath)
	extraEntries := make([]ExtraBackupEntry, 0, len(extraPaths))
	for i, p := range extraPaths {
		extraEntries = append(extraEntries, ExtraBackupEntry{
			Path:      p,
			RelBackup: fmt.Sprintf("extra_%02d_%s", i, filepath.Base(p)),
		})
	}
	_, err = BeginPending(opts.StateDir, PendingUpgrade{
		Component:   ComponentMynet,
		FromVersion: opts.FromVersion,
		ToVersion:   opts.ToVersion,
		BinDir:      opts.BinDir,
		Files:       DefaultFullComponentFiles(DefaultPlatformKey()),
		ExtraFiles:  extraEntries,
		Managed:     true,
		Stage:       "desktop_bundle",
	})
	if err != nil {
		return fmt.Errorf("bundle_tx: 创建全组件快照失败: %w", err)
	}

	// 3 & 4. 执行安装并验证全组件对齐；失败则全量回滚
	runErr := opts.RunInstaller(opts.InstallerPath)
	if runErr == nil && opts.VerifyAligned != nil {
		runErr = opts.VerifyAligned()
	}
	if runErr != nil {
		rbErr := RollbackPending(opts.StateDir, runErr.Error())
		if rbErr != nil {
			return errors.Join(runErr, fmt.Errorf("bundle_tx: 全量回滚未完成: %w", rbErr))
		}
		return errors.Join(runErr, errRolledBack)
	}

	// 5. 全部一致才提交事务并清理备份
	_, commitErr := commitPending(opts.StateDir, true)
	return commitErr
}

func backupExtraEntries(backupDir string, entries []ExtraBackupEntry) ([]ExtraBackupEntry, error) {
	out := make([]ExtraBackupEntry, len(entries))
	copy(out, entries)
	extraRoot := filepath.Join(backupDir, "extra")
	for i := range out {
		src := out[i].Path
		if strings.TrimSpace(src) == "" {
			continue
		}
		st, err := os.Stat(src)
		if err != nil {
			if os.IsNotExist(err) {
				out[i].Missing = true
				continue
			}
			return nil, fmt.Errorf("watchdog: 检查额外备份路径 %s: %w", src, err)
		}
		dst := filepath.Join(extraRoot, out[i].RelBackup)
		if st.IsDir() {
			out[i].IsDir = true
			if err := copyDirRecursive(src, dst); err != nil {
				return nil, fmt.Errorf("watchdog: 备份目录 %s: %w", src, err)
			}
		} else {
			if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
				return nil, err
			}
			if err := copyFileAtomic(src, dst, st.Mode().Perm()); err != nil {
				return nil, fmt.Errorf("watchdog: 备份文件 %s: %w", src, err)
			}
		}
	}
	return out, nil
}

func restoreExtraEntries(backupDir string, entries []ExtraBackupEntry) error {
	extraRoot := filepath.Join(backupDir, "extra")
	var firstErr error
	for _, entry := range entries {
		if strings.TrimSpace(entry.Path) == "" {
			continue
		}
		if entry.Missing {
			if err := os.RemoveAll(entry.Path); err != nil && !os.IsNotExist(err) && firstErr == nil {
				firstErr = fmt.Errorf("移除新增路径 %s: %w", entry.Path, err)
			}
			continue
		}
		bak := filepath.Join(extraRoot, entry.RelBackup)
		if entry.IsDir {
			if err := os.RemoveAll(entry.Path); err != nil && firstErr == nil {
				firstErr = fmt.Errorf("清理目录 %s: %w", entry.Path, err)
				continue
			}
			if err := copyDirRecursive(bak, entry.Path); err != nil && firstErr == nil {
				firstErr = fmt.Errorf("恢复目录 %s: %w", entry.Path, err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(entry.Path), 0o755); err != nil && firstErr == nil {
			firstErr = err
			continue
		}
		if err := replaceSingleFileSafe(bak, entry.Path); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("恢复文件 %s: %w", entry.Path, err)
		}
	}
	return firstErr
}

func copyDirRecursive(srcDir, dstDir string) error {
	return filepath.WalkDir(srcDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dstDir, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm())
		}
		if info.Mode()&os.ModeSymlink != 0 {
			linkTarget, lerr := os.Readlink(path)
			if lerr != nil {
				return lerr
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			return os.Symlink(linkTarget, target)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		return copyFileAtomic(path, target, info.Mode().Perm())
	})
}
