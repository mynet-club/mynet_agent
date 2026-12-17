package upgrade

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/shared/utils"
)

// Install 落盘安装：下载 → sha256 校验 → 解包 → 备份 → 原子替换 → 自检 → 失败回滚。
//
// 此前 NewService 返回的 Install 是个 `return fmt.Errorf("…未注入")` 的桩，
// 于是「升级」这件事从未真正发生过（R4-3 因此撤勾）。

const (
	downloadTimeout = 5 * time.Minute
	maxArtifactSize = 512 << 20 // 产物上限 512MB，防异常响应撑爆磁盘
	backupSuffix    = ".bak"
)

// binaryNamesFor 产物里会被安装的可执行文件（按组件取套件名）。
// webui.html 不在此列——它由 mynetd 的 embed 构建烘进去，不单独落盘替换。
//
// gnb 是**四件套同目录配套**（AGENTS §1.1 / paths.md R2）：缺件不得捡异构建，
// 所以 gnb 按整套装（suiteComplete），缺一个就拒装。
var (
	agentBinaryNames = []string{"mynet", "mynetd"}
	gnbBinaryNames   = []string{"gnb", "gnb_ctl", "gnb_es", "gnb_crypto"}
	wgBinaryNames    = []string{"wg", "wg-quick"}
	utcBinaryNames   = []string{"utcd"}
	trayBinaryNames  = []string{"mynet_tray"}
)

func binaryNamesFor(c Component) []string {
	switch c {
	case ComponentGNB:
		return gnbBinaryNames
	case ComponentWireGuard:
		return wgBinaryNames
	case ComponentUTC:
		return utcBinaryNames
	case ComponentTray:
		return trayBinaryNames
	default:
		return agentBinaryNames
	}
}

// suiteComplete 该组件是否必须整套齐全才许装。
func suiteComplete(c Component) bool { return c == ComponentGNB || c == ComponentMynet }

// defaultInstall 用默认选项安装。
func defaultInstall(a Artifact) error {
	return InstallWith(a, InstallOptions{})
}

// InstallOptions 安装的可调项（测试注入用；零值即生产默认）。
type InstallOptions struct {
	// ManagedAgent 将已验签的配套文件交给临时 CLI 切换。
	ManagedAgent bool
	// BinDir 二进制安装目录；空则取当前可执行文件所在目录。
	BinDir string
	// HTTPDoer 下载用；nil 则用带超时的默认 client。
	HTTPDoer HTTPDoer
	// HealthCheck 替换后自检；返回非 nil 即触发回滚。
	HealthCheck func(binDir string) error
	// RemoveBackup 装完自检通过后删掉 .bak。
	RemoveBackup bool
	// RequireSignature 为 true 时强制校验 Ed25519 产物签名，未签名或验签失败直接拒绝。
	RequireSignature bool
	// TrustedPublicKeys 自定义受信任公钥列表（测试注入用）；空时回退 TrustedReleasePublicKeys。
	TrustedPublicKeys []string
	// StateDir 非空时在替换前写入 upgrade_pending.json 供重启看门狗自动回滚。
	StateDir string
	// FromVersion 升级前版本号（写入 upgrade_pending.json 审计用）。
	FromVersion string
}

// DefaultGNBBinDir 返回本机 GNB 四件套默认安装目录。
// OpenWrt 标准目录为 <MYNET_HOME>/driver/gnb/bin（通常 /etc/mynet/driver/gnb/bin），
// 其余平台落在 <prefix>/bin。
func DefaultGNBBinDir() string {
	if IsOpenWrtHost() {
		return filepath.Join(utils.GetMyNetHome(), "driver", "gnb", "bin")
	}
	return utils.PrefixBinDir()
}

// GNBSuiteStatus 检查指定目录中 GNB 四件套是否完整（gnb/gnb_ctl/gnb_es/gnb_crypto）。
func GNBSuiteStatus(binDir string) (complete bool, missing []string) {
	if strings.TrimSpace(binDir) == "" {
		return false, append([]string(nil), gnbBinaryNames...)
	}
	for _, name := range gnbBinaryNames {
		p := filepath.Join(binDir, name)
		st, err := os.Stat(p)
		if err == nil && !st.IsDir() {
			continue
		}
		pExe := p + ".exe"
		if st2, err2 := os.Stat(pExe); err2 == nil && !st2.IsDir() {
			continue
		}
		missing = append(missing, name)
	}
	return len(missing) == 0, missing
}

// InstallWith 按给定选项安装一个产物。
//
// 顺序刻意如此：**先备份、再替换、自检失败即回滚**。任何一步失败都不允许留下
// 「装了一半」的状态——半装的节点比装不上的节点更难查。
func InstallWith(a Artifact, opts InstallOptions) error {
	if a.URL == "" {
		return fmt.Errorf("install: 产物 URL 为空")
	}
	if a.Checksum == "" {
		// 不静默降级：装一个无法校验的二进制等于放弃完整性保护。
		// ctl 上传时必算 sha256（ReleaseService.php:34），缺了说明索引/数据有问题。
		return fmt.Errorf("install: 产物缺少 sha256 校验和，拒绝安装（%s）", a.URL)
	}

	names := binaryNamesFor(a.Component)
	binDir := opts.BinDir
	if binDir == "" {
		switch a.Component {
		case ComponentGNB:
			binDir = DefaultGNBBinDir()
		case ComponentUTC, ComponentTray:
			binDir = utils.PrefixBinDir()
		default:
			var err error
			binDir, err = currentBinDir()
			if err != nil {
				return fmt.Errorf("install: 推断安装目录失败: %w", err)
			}
		}
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return fmt.Errorf("install: 创建安装目录 %s: %w", binDir, err)
	}

	work, err := os.MkdirTemp("", "mynet-upgrade-")
	if err != nil {
		return fmt.Errorf("install: 建临时目录: %w", err)
	}
	defer os.RemoveAll(work)

	archive := filepath.Join(work, filepath.Base(a.URL))
	if err := download(a.URL, archive, opts.HTTPDoer); err != nil {
		return err
	}

	archiveStat, err := os.Stat(archive)
	if err != nil {
		return fmt.Errorf("install: 读取产物大小失败: %w", err)
	}
	// 磁盘空间预检（保护 OpenWrt overlay 不写满变砖）
	if err := checkDiskSpace(binDir, archiveStat.Size()*3); err != nil {
		return err
	}

	got, err := sha256File(archive)
	if err != nil {
		return fmt.Errorf("install: 计算校验和: %w", err)
	}
	want := normalizeChecksum(a.Checksum)
	if got != want {
		return fmt.Errorf("install: sha256 不匹配\n  期望 %s\n  实际 %s", want, got)
	}

	// Ed25519 离线验签（必须在解包之前执行）
	if opts.ManagedAgent || opts.RequireSignature || a.Signature != "" {
		if a.Signature == "" {
			return fmt.Errorf("install: 产物缺少 Ed25519 签名，拒绝安装（%s）", a.URL)
		}
		pubs := opts.TrustedPublicKeys
		if len(pubs) == 0 {
			pubs = TrustedReleasePublicKeys
		}
		plat, arch := splitPlatformArch(a.Platform)
		prod := a.Product
		if prod == "" {
			prod = a.Component.ProductName()
		}
		fname := a.Filename
		if fname == "" {
			fname = filepath.Base(a.URL)
		}
		meta := ArtifactSignMeta{
			Product:  prod,
			Version:  a.Version,
			Platform: plat,
			Arch:     arch,
			Filename: fname,
			Size:     archiveStat.Size(),
			SHA256:   got,
		}
		if err := VerifyArtifactSignature(a.Signature, meta, pubs); err != nil {
			return fmt.Errorf("install: %w", err)
		}
	}

	unpacked := filepath.Join(work, "unpacked")
	if err := os.MkdirAll(unpacked, 0o755); err != nil {
		return fmt.Errorf("install: 建解包目录: %w", err)
	}
	if err := unpack(archive, unpacked); err != nil {
		return fmt.Errorf("install: 解包: %w", err)
	}

	srcDir, found, err := locateBinaries(unpacked, names)
	if err != nil {
		return err
	}
	if len(found) == 0 {
		return fmt.Errorf("install: 产物里没有 %s 中的任何一个", strings.Join(names, "/"))
	}
	if suiteComplete(a.Component) {
		var missing []string
		have := map[string]bool{}
		for _, n := range found {
			have[strings.TrimSuffix(n, ".exe")] = true
		}
		for _, n := range names {
			if !have[n] {
				missing = append(missing, n)
			}
		}
		if len(missing) > 0 {
			return fmt.Errorf("install: %s 套件缺件 %s（整套 %s 缺一不装）",
				a.Component, strings.Join(missing, "/"), strings.Join(names, "/"))
		}
	}

	if opts.ManagedAgent {
		if a.Component != ComponentMynet || opts.StateDir == "" {
			return fmt.Errorf("invalid managed Agent installation")
		}
		return queueAgent(srcDir, binDir, opts.StateDir, opts.FromVersion, a.Version)
	}
	// 写入 Pending-Commit 看门狗回滚快照（若启用 StateDir）
	if opts.StateDir != "" {
		if _, err := BeginPending(opts.StateDir, PendingUpgrade{
			Component:   a.Component,
			FromVersion: opts.FromVersion,
			ToVersion:   a.Version,
			BinDir:      binDir,
			Files:       found,
		}); err != nil {
			return fmt.Errorf("install: %w", err)
		}
	}

	// ── 备份 → 替换 → 自检 → 失败回滚 ──────────────────────────
	backups, err := backupBinaries(binDir, found)
	if err != nil {
		return fmt.Errorf("install: 备份旧二进制: %w", err)
	}

	if err := replaceBinaries(srcDir, binDir, found); err != nil {
		restoreErr := restoreBinaries(binDir, backups, found)
		if restoreErr != nil {
			return fmt.Errorf("install: 替换失败（%w），且回滚也失败（%v）—— 需人工介入", err, restoreErr)
		}
		return fmt.Errorf("install: 替换失败已回滚: %w", err)
	}

	check := opts.HealthCheck
	if check == nil {
		switch a.Component {
		case ComponentGNB:
			check = gnbHealthCheck
		case ComponentUTC:
			check = utcHealthCheck
		default:
			check = defaultHealthCheck
		}
	}
	if err := check(binDir); err != nil {
		restoreErr := restoreBinaries(binDir, backups, found)
		if restoreErr != nil {
			return fmt.Errorf("install: 自检失败（%w），且回滚也失败（%v）—— 需人工介入", err, restoreErr)
		}
		return fmt.Errorf("install: 自检失败已回滚: %w", err)
	}

	if opts.RemoveBackup {
		removeBackups(backups)
	}
	return nil
}

// currentBinDir 取当前可执行文件所在目录。
func currentBinDir() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return filepath.Dir(exe), nil
}

func download(url, dest string, hc HTTPDoer) error {
	if hc == nil {
		hc = &http.Client{Timeout: downloadTimeout}
	}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("install: 构造下载请求: %w", err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("install: 下载 %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("install: 下载 %s 返回 %d", url, resp.StatusCode)
	}

	f, err := os.Create(dest)
	if err != nil {
		return fmt.Errorf("install: 建临时文件: %w", err)
	}
	defer f.Close()

	n, err := io.Copy(f, io.LimitReader(resp.Body, maxArtifactSize+1))
	if err != nil {
		return fmt.Errorf("install: 写入 %s: %w", dest, err)
	}
	if n > maxArtifactSize {
		return fmt.Errorf("install: 产物超过 %d 字节上限", maxArtifactSize)
	}
	return nil
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// unpack 按扩展名解包，统一铺到 destDir。
//
// 归档内可能有顶层目录（pack.sh 保留了与产物同名的顶层目录），
// 故解包后由 locateBinaries 递归找二进制，不假设固定层级。
func unpack(archive, destDir string) error {
	lower := strings.ToLower(archive)
	switch {
	case strings.HasSuffix(lower, ".zip"):
		return unpackZip(archive, destDir)
	case strings.HasSuffix(lower, ".tgz"), strings.HasSuffix(lower, ".tar.gz"):
		return unpackTarGz(archive, destDir)
	default:
		return fmt.Errorf("不支持的归档格式: %s（只认 .tgz/.tar.gz/.zip）", filepath.Base(archive))
	}
}

func unpackTarGz(archive, destDir string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("gzip: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		// 防目录穿越：归档项不得逃出 destDir
		target, err := safeJoin(destDir, hdr.Name)
		if err != nil {
			return err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, os.FileMode(hdr.Mode)&0o777)
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, io.LimitReader(tr, maxArtifactSize)); err != nil {
				out.Close()
				return err
			}
			out.Close()
		}
	}
}

func unpackZip(archive, destDir string) error {
	zr, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	defer zr.Close()

	for _, zf := range zr.File {
		target, err := safeJoin(destDir, zf.Name)
		if err != nil {
			return err
		}
		if zf.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := zf.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, zf.Mode()&0o777)
		if err != nil {
			rc.Close()
			return err
		}
		if _, err := io.Copy(out, io.LimitReader(rc, maxArtifactSize)); err != nil {
			out.Close()
			rc.Close()
			return err
		}
		out.Close()
		rc.Close()
	}
	return nil
}

// safeJoin 把归档项名安全地拼到 base 下，拒绝逃逸。
//
// **显式拒绝 `..` 分量**而不是靠 filepath.Clean 归一化掉：
// Clean("/../../escaped") 会得到 "/escaped"，穿越被「中和」成 base 内的路径 ——
// 逃不出去，但畸形/敌意归档会被静默接受，出问题时无从察觉。合法归档不含 `..`。
func safeJoin(base, name string) (string, error) {
	slash := filepath.ToSlash(name)
	for _, part := range strings.Split(slash, "/") {
		if part == ".." {
			return "", fmt.Errorf("归档项试图逃出解包目录（含 .. 分量）: %s", name)
		}
	}

	clean := strings.TrimPrefix(filepath.Clean(slash), "/")
	target := filepath.Join(base, clean)
	rel, err := filepath.Rel(base, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("归档项试图逃出解包目录: %s", name)
	}
	return target, nil
}

// locateBinaries 在解包结果里递归找可执行文件，返回它们所在的**同一个**目录。
//
// 要求同目录：产物是「一整套二进制」，混装不同目录的版本会造成
// mynet 与 mynetd 版本不一致（共享内存布局/协议可能不兼容）。
func locateBinaries(root string, names []string) (string, []string, error) {
	byName := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		base := filepath.Base(path)
		for _, want := range names {
			if base == want || base == want+".exe" {
				if prev, dup := byName[base]; dup {
					return fmt.Errorf("产物里有多个 %s：%s 与 %s", base, prev, path)
				}
				byName[base] = path
			}
		}
		return nil
	})
	if err != nil {
		return "", nil, err
	}

	if len(byName) == 0 {
		return "", nil, nil
	}

	dir := filepath.Dir(byName[firstKey(byName)])
	for name, path := range byName {
		if filepath.Dir(path) != dir {
			return "", nil, fmt.Errorf("产物里 %s 与其他二进制不在同一目录（%s vs %s）",
				name, filepath.Dir(path), dir)
		}
	}

	found := make([]string, 0, len(byName))
	for _, n := range names {
		if _, ok := byName[n]; ok {
			found = append(found, n)
		} else if _, ok := byName[n+".exe"]; ok {
			found = append(found, n+".exe")
		}
	}
	return dir, found, nil
}

func firstKey(m map[string]string) string {
	best := ""
	for k := range m {
		if best == "" || k < best {
			best = k
		}
	}
	return best
}

// backupBinaries 把待替换的现有二进制改名为 <name>.bak。
// 返回 name → 备份路径（只含**确实存在**的旧文件）。
func backupBinaries(binDir string, names []string) (map[string]string, error) {
	backups := map[string]string{}
	for _, name := range names {
		cur := filepath.Join(binDir, name)
		if _, err := os.Stat(cur); err != nil {
			if os.IsNotExist(err) {
				continue // 首次安装，没有旧文件可备份
			}
			return nil, err
		}
		bak := cur + backupSuffix
		_ = os.Remove(bak)
		if err := os.Rename(cur, bak); err != nil {
			// 已改名的要回滚回去，不留半备份状态
			_ = restoreBinaries(binDir, backups, names)
			return nil, fmt.Errorf("备份 %s: %w", name, err)
		}
		backups[name] = bak
	}
	return backups, nil
}

// replaceBinaries 把新二进制原子地放到 binDir。
//
// 先写同目录临时文件再 rename：跨文件系统 rename 会失败，且 rename 是原子的，
// 避免出现「写了一半的可执行文件」。
func replaceBinaries(srcDir, binDir string, names []string) error {
	for _, name := range names {
		src := filepath.Join(srcDir, name)
		dst := filepath.Join(binDir, name)
		if err := replaceSingleFileSafe(src, dst); err != nil {
			return fmt.Errorf("落位 %s: %w", name, err)
		}
	}
	return nil
}

func splitPlatformArch(platform string) (string, string) {
	parts := strings.SplitN(strings.TrimSpace(platform), "/", 2)
	if len(parts) == 2 {
		return parts[0], parts[1]
	}
	return parts[0], ""
}

// utcHealthCheck utcd 二进制冷探针：确认可执行且不缺动态库（如 OpenWrt musl/OpenSSL）。
func utcHealthCheck(binDir string) error {
	bin := filepath.Join(binDir, "utcd")
	if _, err := os.Stat(bin); err != nil {
		alt := filepath.Join(binDir, "utcd.exe")
		if _, err2 := os.Stat(alt); err2 == nil {
			bin = alt
		} else {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "--version")
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	// 某些 utcd 构建用 -h 打印用法并退出，只要能跑起来输出内容且非 exec/库缺失错误即视为可执行
	cmd2 := exec.CommandContext(ctx, bin, "-h")
	out2, err2 := cmd2.CombinedOutput()
	if len(out2) > 0 && (err2 == nil || strings.Contains(strings.ToLower(string(out2)), "usage")) {
		return nil
	}
	return fmt.Errorf("自检失败（%s）: %w (%s)", bin, err, truncate(string(out), 160))
}

// restoreBinaries 从备份恢复。缺失的备份项按「原本就不存在」处理（删掉新文件）。
func restoreBinaries(binDir string, backups map[string]string, names []string) error {
	var firstErr error
	for _, name := range names {
		bak, ok := backups[name]
		if !ok {
			// 原本没有这个二进制，回滚就是把它删掉
			if err := os.Remove(filepath.Join(binDir, name)); err != nil && !os.IsNotExist(err) && firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := os.Rename(bak, filepath.Join(binDir, name)); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func removeBackups(backups map[string]string) {
	for _, bak := range backups {
		_ = os.Remove(bak)
	}
}

// runVersionProbe 跑 `mynet version` 并取 stdout。带超时——自检不能挂死升级流程。
func runVersionProbe(bin string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "version").Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// defaultHealthCheck 自检：装好的 mynet 必须能跑起来并报出版本。
//
// 管理服务使用 queueAgent 和 checkPair，包含 mynetd 探针。
func defaultHealthCheck(binDir string) error {
	bin := filepath.Join(binDir, "mynet")
	if _, err := os.Stat(bin); err != nil {
		alt := filepath.Join(binDir, "mynet.exe")
		if _, err2 := os.Stat(alt); err2 == nil {
			bin = alt
		} else if os.IsNotExist(err) {
			return nil // 本次没装 mynet，无从自检
		} else {
			return err
		}
	}
	out, err := runVersionProbe(bin)
	if err != nil {
		return fmt.Errorf("自检失败（%s version）: %w", bin, err)
	}
	if strings.TrimSpace(out) == "" {
		return fmt.Errorf("自检失败：%s version 无输出", bin)
	}
	return nil
}

// gnbHealthCheck gnb 套件自检：gnb --version 能跑且带版本串。
// 只探 gnb 本体（四件套同目录已由完整性检查保证），不碰 gnb_ctl ——
// 它输出的是 ctl block，不适合当探针。
func gnbHealthCheck(binDir string) error {
	bin := filepath.Join(binDir, "gnb")
	if _, err := os.Stat(bin); err != nil {
		alt := filepath.Join(binDir, "gnb.exe")
		if _, err2 := os.Stat(alt); err2 == nil {
			bin = alt
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "--version").Output()
	if err != nil {
		return fmt.Errorf("自检失败（%s --version）: %w", bin, err)
	}
	if !strings.Contains(string(out), "GNB") {
		return fmt.Errorf("自检失败：%s --version 输出不含 GNB 版本串：%q", bin, out)
	}
	return nil
}

// VerifyReleaseMetadata checks the signed index entry before previewing an update.
// InstallWith repeats verification against the actual bytes before unpacking.
func (a Artifact) VerifyReleaseMetadata() error {
	platform, arch := splitPlatformArch(a.Platform)
	product := a.Product
	if product == "" {
		product = a.Component.ProductName()
	}
	file := a.Filename
	if file == "" {
		file = filepath.Base(a.URL)
	}
	return VerifyArtifactSignature(a.Signature, ArtifactSignMeta{Product: product, Version: a.Version, Platform: platform, Arch: arch, Filename: file, Size: a.Size, SHA256: normalizeChecksum(a.Checksum)}, TrustedReleasePublicKeys)
}
