package mynet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const shareMountTimeout = 95 * time.Second

// ShareMountEntry 描述当前已挂载的 MyNet 对端 SMB 共享。
type ShareMountEntry struct {
	VIP       string `json:"vip"`
	ShareName string `json:"share_name"`
	Path      string `json:"path"`
	URL       string `json:"url"`
	Backend   string `json:"backend"`
	Mounted   bool   `json:"mounted"`
}

// ShareMountResult 描述单次挂载返回的路径与平台后端类型。
type ShareMountResult struct {
	Path    string
	Backend string
}

// ShareUnmountResult 描述推出共享的结果。
type ShareUnmountResult struct {
	Unmounted bool   `json:"unmounted"`
	Cleaned   bool   `json:"cleaned,omitempty"`
	VIP       string `json:"vip,omitempty"`
	ShareName string `json:"share_name,omitempty"`
	Path      string `json:"path,omitempty"`
	ErrorCode string `json:"error_code,omitempty"`
	Guidance  string `json:"guidance,omitempty"`
}

func documentsDir(u shareDesktopUser) string {
	if u.Documents != "" {
		return u.Documents
	}
	home := u.HomeDir
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "linux":
		if home == os.Getenv("HOME") {
			cmd = exec.Command("xdg-user-dir", "DOCUMENTS")
		}
	}
	if cmd != nil {
		if out, err := cmd.Output(); err == nil {
			path := strings.TrimSpace(string(out))
			if filepath.IsAbs(path) && path != home {
				return path
			}
		}
	}
	return filepath.Join(home, "Documents")
}

func defaultShareDir() string {
	u, err := shareDesktopUserFn()
	if err != nil || u.HomeDir == "" {
		return "~/Documents/MyNet/Share"
	}
	return filepath.Join(documentsDir(u), "MyNet", "Share")
}

func validPeer(ip string) bool {
	a := net.ParseIP(ip)
	return a != nil && a.To4() != nil && a.String() == ip && a.IsGlobalUnicast()
}

func mountStatus(list, dir, vip, name string) (matched, occupied bool) {
	for _, line := range strings.Split(list, "\n") {
		src, rest, ok := strings.Cut(line, " on ")
		if !ok || !(strings.HasPrefix(rest, dir+" (") || strings.HasPrefix(rest, dir+" type ")) {
			continue
		}
		if !strings.HasPrefix(src, "//") || !(strings.HasPrefix(rest, dir+" (smbfs,") || strings.HasPrefix(rest, dir+" type cifs ")) {
			return false, true
		}
		src = strings.TrimPrefix(src, "//")
		if i := strings.LastIndex(src, "@"); i >= 0 {
			src = src[i+1:]
		}
		return strings.EqualFold(src, vip+"/"+name), true
	}
	return false, false
}

// parsePOSIXMounts 解析 macOS / Linux `mount` 输出中落在 MyNet 根目录下的 SMB/CIFS 挂载。
func parsePOSIXMounts(list, root, backend string) []ShareMountEntry {
	cleanRoot := filepath.Clean(root)
	prefix := cleanRoot + "/"
	entries := make([]ShareMountEntry, 0)
	for _, line := range strings.Split(list, "\n") {
		src, rest, ok := strings.Cut(line, " on ")
		if !ok || !strings.HasPrefix(src, "//") {
			continue
		}
		var dir string
		if idx := strings.Index(rest, " (smbfs,"); idx > 0 {
			dir = rest[:idx]
		} else if idx := strings.Index(rest, " type cifs "); idx > 0 {
			dir = rest[:idx]
		} else {
			continue
		}
		dir = filepath.Clean(dir)
		if !strings.HasPrefix(dir, prefix) {
			continue
		}
		hostShare := strings.TrimPrefix(src, "//")
		if at := strings.LastIndex(hostShare, "@"); at >= 0 {
			hostShare = hostShare[at+1:]
		}
		vip, shareName, ok := strings.Cut(hostShare, "/")
		if !ok || !validPeer(vip) || strings.TrimSpace(shareName) == "" {
			continue
		}
		entries = append(entries, ShareMountEntry{
			VIP:       vip,
			ShareName: shareName,
			Path:      dir,
			URL:       fmt.Sprintf("smb://%s/%s", vip, shareName),
			Backend:   backend,
			Mounted:   true,
		})
	}
	return entries
}

// parseLinuxGVFSMounts 扫描 /run/user/<uid>/gvfs 下的 smb-share 挂载点。
func parseLinuxGVFSMounts(uid string) []ShareMountEntry {
	if strings.TrimSpace(uid) == "" {
		return nil
	}
	gvfsDir := filepath.Join("/run/user", uid, "gvfs")
	items, err := os.ReadDir(gvfsDir)
	if err != nil {
		return nil
	}
	entries := make([]ShareMountEntry, 0)
	for _, item := range items {
		name := item.Name()
		if !strings.HasPrefix(name, "smb-share:") {
			continue
		}
		var vip, shareName string
		for _, part := range strings.Split(strings.TrimPrefix(name, "smb-share:"), ",") {
			k, v, ok := strings.Cut(part, "=")
			if !ok {
				continue
			}
			switch k {
			case "server":
				vip = strings.TrimSpace(v)
			case "share":
				shareName = strings.TrimSpace(v)
			}
		}
		if !validPeer(vip) || shareName == "" {
			continue
		}
		entries = append(entries, ShareMountEntry{
			VIP:       vip,
			ShareName: shareName,
			Path:      filepath.Join(gvfsDir, name),
			URL:       fmt.Sprintf("smb://%s/%s", vip, shareName),
			Backend:   "linux_gvfs",
			Mounted:   true,
		})
	}
	return entries
}

// parseWindowsSmbMappings 解析 PowerShell Get-SmbMapping JSON 输出（兼容单对象或数组）。
func parseWindowsSmbMappings(raw []byte) []ShareMountEntry {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return []ShareMountEntry{}
	}
	type psMapping struct {
		RemotePath string `json:"RemotePath"`
		Status     any    `json:"Status"`
	}
	var list []psMapping
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return []ShareMountEntry{}
		}
	} else {
		var single psMapping
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return []ShareMountEntry{}
		}
		list = []psMapping{single}
	}
	entries := make([]ShareMountEntry, 0, len(list))
	for _, m := range list {
		rp := strings.TrimSpace(m.RemotePath)
		if !strings.HasPrefix(rp, `\\`) {
			continue
		}
		rest := strings.TrimPrefix(rp, `\\`)
		vip, shareName, ok := strings.Cut(rest, `\`)
		if !ok || !validPeer(vip) || strings.TrimSpace(shareName) == "" {
			continue
		}
		// 去掉可能多余的子路径
		if idx := strings.Index(shareName, `\`); idx >= 0 {
			shareName = shareName[:idx]
		}
		statusStr := strings.TrimSpace(fmt.Sprint(m.Status))
		mounted := m.Status == nil || statusStr == "" || strings.EqualFold(statusStr, "OK") || statusStr == "0"
		entries = append(entries, ShareMountEntry{
			VIP:       vip,
			ShareName: shareName,
			Path:      `\\` + vip + `\` + shareName,
			URL:       fmt.Sprintf("smb://%s/%s", vip, shareName),
			Backend:   "windows_smb",
			Mounted:   mounted,
		})
	}
	return entries
}

func linuxHasDesktopSession(u shareDesktopUser) bool {
	if u.DBusAddress != "" || u.Display != "" || u.WaylandDisplay != "" {
		return true
	}
	return os.Getenv("DBUS_SESSION_BUS_ADDRESS") != "" || os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
}

func linuxDesktopEnv(u shareDesktopUser) []string {
	env := os.Environ()
	if u.HomeDir != "" {
		env = append(env, "HOME="+u.HomeDir)
	}
	if u.UID != "" {
		env = append(env, "XDG_RUNTIME_DIR=/run/user/"+u.UID)
	}
	if u.DBusAddress != "" {
		env = append(env, "DBUS_SESSION_BUS_ADDRESS="+u.DBusAddress)
	}
	if u.Display != "" {
		env = append(env, "DISPLAY="+u.Display)
	}
	if u.WaylandDisplay != "" {
		env = append(env, "WAYLAND_DISPLAY="+u.WaylandDisplay)
	}
	return env
}

func linuxRunAsDesktop(ctx context.Context, u shareDesktopUser, bin string, args ...string) *exec.Cmd {
	if os.Geteuid() == 0 && u.Username != "" && u.Username != "root" {
		full := append([]string{"-n", "-u", u.Username, "--", bin}, args...)
		cmd := exec.CommandContext(ctx, "/usr/bin/sudo", full...)
		cmd.Env = linuxDesktopEnv(u)
		return cmd
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = linuxDesktopEnv(u)
	return cmd
}

func linuxGioMount(ctx context.Context, u shareDesktopUser, vip, name string) (string, error) {
	if _, err := exec.LookPath("gio"); err != nil {
		return "", err
	}
	if !linuxHasDesktopSession(u) {
		return "", errors.New("no linux desktop session")
	}
	smbURL := fmt.Sprintf("smb://%s/%s", vip, name)
	cmd := linuxRunAsDesktop(ctx, u, "gio", "mount", "-a", smbURL)
	if out, err := cmd.CombinedOutput(); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if !strings.Contains(strings.ToLower(string(out)), "already mounted") {
			return "", err
		}
	}
	uid := u.UID
	if uid == "" {
		uid = fmt.Sprintf("%d", os.Getuid())
	}
	gvfsPath := filepath.Join("/run/user", uid, "gvfs", fmt.Sprintf("smb-share:server=%s,share=%s", vip, name))
	if info, err := os.Stat(gvfsPath); err == nil && info.IsDir() {
		return gvfsPath, nil
	}
	return "", errors.New("gvfs path unavailable")
}

func mountPeerDirectory(u shareDesktopUser, vip, name, login, pass string) (ShareMountResult, error) {
	if !validPeer(vip) || name == "" || sanitizeShareName(name) != name || strings.ContainsAny(login, ",/\\\r\n") {
		return ShareMountResult{}, errors.New("无效的共享地址或用户")
	}
	root := filepath.Join(documentsDir(u), "MyNet")
	if err := shareEnsureDirFn(root, u); err != nil {
		return ShareMountResult{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), shareMountTimeout)
	defer cancel()

	// 全平台统一做 TCP 445 预检，离线/防火墙拦截 4s 快速失败
	if err := checkSMBPort(ctx, vip); err != nil {
		return ShareMountResult{}, err
	}

	if runtime.GOOS == "windows" {
		return mountWindowsSMB(ctx, root, vip, name, login, pass)
	}

	legacyDir := filepath.Join(root, vip)
	dir := filepath.Join(root, vip, name)
	backend := "macos_netfs"
	if runtime.GOOS == "linux" {
		backend = "linux_cifs"
	}

	// Linux 桌面会话且无显式凭据时优先尝试免 root 的 gio mount（GVFS）
	if runtime.GOOS == "linux" && login == "" && pass == "" {
		if gvfsPath, err := linuxGioMount(ctx, u, vip, name); err == nil && gvfsPath != "" {
			return ShareMountResult{Path: gvfsPath, Backend: "linux_gvfs"}, nil
		}
	}

	statusFor := func(target string) (bool, bool, error) {
		out, err := exec.CommandContext(ctx, "mount").Output()
		matched, occupied := mountStatus(string(out), target, vip, name)
		return matched, occupied, err
	}

	// 兼容旧版 <Documents>/MyNet/<vip> 已挂载同一共享的场景
	if matched, occupied, err := statusFor(legacyDir); err != nil {
		return ShareMountResult{}, err
	} else if matched {
		return ShareMountResult{Path: legacyDir, Backend: backend}, nil
	} else if occupied {
		return ShareMountResult{}, &mountFailure{"SHARE_MOUNT_BUSY", "该设备旧版目录 MyNet/" + vip + " 已有其他挂载，请先推出。"}
	}

	if matched, occupied, err := statusFor(dir); err != nil {
		return ShareMountResult{}, err
	} else if matched {
		return ShareMountResult{Path: dir, Backend: backend}, nil
	} else if occupied {
		return ShareMountResult{}, &mountFailure{"SHARE_MOUNT_BUSY", "该共享目录已有其他挂载，请先推出。"}
	}

	if err := shareEnsureDirFn(dir, u); err != nil {
		return ShareMountResult{}, err
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		return ShareMountResult{}, &mountFailure{"SHARE_DIRECTORY_BUSY", "本机 MyNet/" + vip + "/" + name + " 非空或不可访问，请先移走本地文件。"}
	}

	if runtime.GOOS == "darwin" {
		if err := macMount(ctx, u, vip, name, dir, login, pass); err != nil {
			_ = os.Remove(dir)
			return ShareMountResult{}, err
		}
	} else {
		if err := mountLinuxCIFS(ctx, u, vip, name, dir, login, pass); err != nil {
			_ = os.Remove(dir)
			return ShareMountResult{}, err
		}
	}

	if matched, _, err := statusFor(dir); err != nil || !matched {
		return ShareMountResult{}, &mountFailure{"SHARE_MOUNT_UNVERIFIED", "系统未在 MyNet/" + vip + "/" + name + " 确认目标共享，请检查已有挂载。"}
	}
	return ShareMountResult{Path: dir, Backend: backend}, nil
}

func mountWindowsSMB(ctx context.Context, root, vip, name, login, pass string) (ShareMountResult, error) {
	unc := `\\` + vip + `\` + name
	shortcut := filepath.Join(root, vip+"_"+name+".lnk")
	psScript := `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$unc = $env:MYNET_UNC
$lnk = $env:MYNET_SHORTCUT
$raw = [Console]::In.ReadToEnd()
$creds = $null
if ($raw -and $raw.Trim().Length -gt 0) {
  $creds = $raw | ConvertFrom-Json
}
$existing = Get-SmbMapping -RemotePath $unc -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'OK' }
if (-not $existing) {
  $opts = @{ RemotePath = $unc; Persistent = $false }
  if ($creds -and ($creds.password -or $creds.username)) {
    if ($creds.username) { $opts.UserName = [string]$creds.username }
    if ($creds.password) { $opts.Password = [string]$creds.password }
  }
  try {
    New-SmbMapping @opts | Out-Null
  } catch {
    $msg = $_.Exception.Message
    if ($_.Exception.InnerException -and $_.Exception.InnerException.Message) {
      $msg = $msg + ' ' + $_.Exception.InnerException.Message
    }
    $code = $null
    if ($_.Exception.ErrorData -and $_.Exception.ErrorData.error_Code) { $code = $_.Exception.ErrorData.error_Code }
    elseif ($_.Exception.NativeErrorCode -and ("$($_.Exception.NativeErrorCode)" -match '^\d+$')) { $code = $_.Exception.NativeErrorCode }
    elseif ($msg -match '(?i)(?:system error|error code|win32|status)\s*[:=#]?\s*(\d+)') { $code = $Matches[1] }
    if ($code) { [Console]::Error.WriteLine("MYNET_WIN32:$code") }
    [Console]::Error.WriteLine($msg)
    exit 1
  }
}
if (-not (Test-Path -LiteralPath $unc -PathType Container)) {
  [Console]::Error.WriteLine("MYNET_ERR:UNAVAILABLE")
  exit 1
}
try {
  $shell = New-Object -ComObject WScript.Shell
  $sc = $shell.CreateShortcut($lnk)
  $sc.TargetPath = $unc
  $sc.Description = "MyNet Share " + $unc
  $sc.Save()
} catch { }
`
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", psScript)
	done, err := prepareDesktopCommand(cmd)
	if err != nil {
		return ShareMountResult{}, err
	}
	defer done()
	if cmd.Env == nil {
		cmd.Env = os.Environ()
	}
	cmd.Env = append(cmd.Env, "MYNET_UNC="+unc, "MYNET_SHORTCUT="+shortcut)
	credsRaw, _ := json.Marshal(map[string]string{
		"username": login,
		"password": pass,
	})
	cmd.Stdin = bytes.NewReader(credsRaw)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return ShareMountResult{}, ctx.Err()
	}
	if err != nil {
		return ShareMountResult{}, parseWindowsMountError(string(out), login != "" || pass != "")
	}
	return ShareMountResult{Path: unc, Backend: "windows_smb"}, nil
}

func mountLinuxCIFS(ctx context.Context, u shareDesktopUser, vip, name, dir, login, pass string) error {
	opts := []string{"nosuid", "nodev", "noexec"}
	if u.UID != "" {
		opts = append(opts, "uid="+u.UID)
	}
	if u.GID != "" {
		opts = append(opts, "gid="+u.GID)
	}
	var credFile string
	if login == "" && pass == "" {
		opts = append(opts, "guest")
	} else {
		f, err := os.CreateTemp("", "mynet-cifs-*")
		if err != nil {
			return err
		}
		credFile = f.Name()
		defer os.Remove(credFile)
		_ = f.Chmod(0o600)
		_, _ = fmt.Fprintf(f, "username=%s\npassword=%s\n", login, pass)
		_ = f.Close()
		opts = append(opts, "credentials="+credFile)
	}
	cmd := exec.CommandContext(ctx, "mount", "-t", "cifs", "//"+vip+"/"+name, dir, "-o", strings.Join(opts, ","))
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	lower := strings.ToLower(string(out))
	if strings.Contains(lower, "permission denied") || strings.Contains(lower, "error(13)") || strings.Contains(lower, "status_logon_failure") {
		if login == "" && pass == "" {
			return &mountFailure{"SHARE_AUTH_REQUIRED", "对方共享需要账号密码，请输入对方设备的登录凭据。"}
		}
		return &mountFailure{"SHARE_AUTH_DENIED", "凭据被拒绝或权限不足，请检查用户名和密码。"}
	}
	if strings.Contains(lower, "no such file or directory") || strings.Contains(lower, "bad_network_name") {
		return &mountFailure{"SHARE_NOT_FOUND", "对方未提供此共享目录，请确认共享名和共享状态。"}
	}
	return &mountFailure{"SHARE_MOUNT_FAILED", "Linux CIFS 挂载失败，请确认已安装 cifs-utils 并检查对方共享状态。"}
}

func listMountedShares(u shareDesktopUser) ([]ShareMountEntry, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	root := filepath.Join(documentsDir(u), "MyNet")

	switch runtime.GOOS {
	case "windows":
		ps := `Get-SmbMapping -ErrorAction SilentlyContinue | Where-Object { $_.RemotePath -match '^\\\\\d+\.\d+\.\d+\.\d+\\' } | Select-Object RemotePath,@{N='Status';E={$_.Status.ToString()}} | ConvertTo-Json -Compress`
		cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps)
		done, err := prepareDesktopCommand(cmd)
		if err != nil {
			return nil, err
		}
		defer done()
		out, err := cmd.Output()
		if err != nil {
			return []ShareMountEntry{}, nil
		}
		return parseWindowsSmbMappings(out), nil

	case "darwin":
		out, err := exec.CommandContext(ctx, "mount").Output()
		if err != nil {
			return nil, err
		}
		return parsePOSIXMounts(string(out), root, "macos_netfs"), nil

	default:
		entries := make([]ShareMountEntry, 0)
		if out, err := exec.CommandContext(ctx, "mount").Output(); err == nil {
			entries = append(entries, parsePOSIXMounts(string(out), root, "linux_cifs")...)
		}
		uid := u.UID
		if uid == "" {
			uid = fmt.Sprintf("%d", os.Getuid())
		}
		entries = append(entries, parseLinuxGVFSMounts(uid)...)
		return entries, nil
	}
}

func unmountPeerDirectory(u shareDesktopUser, vip, shareName, targetPath string) (ShareUnmountResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	root := filepath.Join(documentsDir(u), "MyNet")

	if runtime.GOOS == "windows" {
		unc := strings.TrimSpace(targetPath)
		if unc == "" && vip != "" {
			if shareName == "" {
				shareName = "MyNetShare"
			}
			unc = `\\` + vip + `\` + shareName
		}
		if !strings.HasPrefix(unc, `\\`) {
			return ShareUnmountResult{}, errors.New("无效的 Windows 共享路径")
		}
		// 提取 vip 和 shareName 用于清理 .lnk 快捷方式与旧版符号链接
		rest := strings.TrimPrefix(unc, `\\`)
		parsedVIP, parsedShare, _ := strings.Cut(rest, `\`)
		if vip == "" {
			vip = parsedVIP
		}
		if shareName == "" {
			shareName = parsedShare
		}
		shortcut := filepath.Join(root, vip+"_"+shareName+".lnk")
		legacyLink := filepath.Join(root, vip)
		ps := `
$ErrorActionPreference = 'SilentlyContinue'
$unc = $env:MYNET_UNC
$lnk = $env:MYNET_SHORTCUT
$legacy = $env:MYNET_LEGACY
$m = Get-SmbMapping -RemotePath $unc -ErrorAction SilentlyContinue
if ($m) {
  Remove-SmbMapping -RemotePath $unc -Force -UpdateProfile:$false -ErrorAction Stop
}
if ($lnk -and (Test-Path -LiteralPath $lnk)) {
  Remove-Item -LiteralPath $lnk -Force -ErrorAction SilentlyContinue
}
if ($legacy -and (Test-Path -LiteralPath $legacy)) {
  $it = Get-Item -LiteralPath $legacy -Force -ErrorAction SilentlyContinue
  if ($it -and $it.LinkType -eq 'SymbolicLink') {
    Remove-Item -LiteralPath $legacy -Force -ErrorAction SilentlyContinue
  }
}
`
		cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps)
		done, err := prepareDesktopCommand(cmd)
		if err != nil {
			return ShareUnmountResult{}, err
		}
		defer done()
		if cmd.Env == nil {
			cmd.Env = os.Environ()
		}
		cmd.Env = append(cmd.Env, "MYNET_UNC="+unc, "MYNET_SHORTCUT="+shortcut, "MYNET_LEGACY="+legacyLink)
		if out, err := cmd.CombinedOutput(); err != nil {
			lower := strings.ToLower(string(out))
			if strings.Contains(lower, "in use") || strings.Contains(lower, "open files") {
				return ShareUnmountResult{}, &mountFailure{"SHARE_UNMOUNT_BUSY", "共享目录正在被其他应用占用，请关闭相关文件后重试。"}
			}
			return ShareUnmountResult{}, &mountFailure{"SHARE_UNMOUNT_FAILED", "无法断开 Windows SMB 映射，请关闭资源管理器窗口后重试。"}
		}
		return ShareUnmountResult{
			Unmounted: true,
			Cleaned:   true,
			VIP:       vip,
			ShareName: shareName,
			Path:      unc,
		}, nil
	}

	// POSIX (macOS / Linux): 优先在已挂载列表中查找精确匹配
	mounted, _ := listMountedShares(u)
	var matched *ShareMountEntry
	for i := range mounted {
		m := &mounted[i]
		if targetPath != "" && filepath.Clean(m.Path) == filepath.Clean(targetPath) {
			matched = m
			break
		}
		if vip != "" && m.VIP == vip && (shareName == "" || strings.EqualFold(m.ShareName, shareName)) {
			matched = m
			break
		}
	}

	resolvedPath := strings.TrimSpace(targetPath)
	resolvedBackend := ""
	if matched != nil {
		resolvedPath = matched.Path
		resolvedBackend = matched.Backend
		if vip == "" {
			vip = matched.VIP
		}
		if shareName == "" {
			shareName = matched.ShareName
		}
	} else if resolvedPath == "" && vip != "" {
		if shareName != "" {
			resolvedPath = filepath.Join(root, vip, shareName)
		} else {
			resolvedPath = filepath.Join(root, vip)
		}
	}

	if matched != nil {
		if runtime.GOOS == "darwin" {
			if err := macUnmount(ctx, u, resolvedPath); err != nil {
				return ShareUnmountResult{}, err
			}
		} else if resolvedBackend == "linux_gvfs" || strings.Contains(resolvedPath, "/gvfs/smb-share:") {
			smbURL := fmt.Sprintf("smb://%s/%s", vip, shareName)
			cmd := linuxRunAsDesktop(ctx, u, "gio", "mount", "-u", smbURL)
			if out, err := cmd.CombinedOutput(); err != nil {
				lower := strings.ToLower(string(out))
				if strings.Contains(lower, "busy") {
					return ShareUnmountResult{}, &mountFailure{"SHARE_UNMOUNT_BUSY", "共享目录正在被占用，请关闭相关文件后重试。"}
				}
				return ShareUnmountResult{}, &mountFailure{"SHARE_UNMOUNT_FAILED", "无法推出 GVFS 共享目录。"}
			}
		} else {
			out, err := exec.CommandContext(ctx, "umount", resolvedPath).CombinedOutput()
			if err != nil {
				lower := strings.ToLower(string(out))
				if strings.Contains(lower, "busy") {
					return ShareUnmountResult{}, &mountFailure{"SHARE_UNMOUNT_BUSY", "共享目录正在被占用，请关闭相关文件后重试。"}
				}
				if !strings.Contains(lower, "not mounted") {
					return ShareUnmountResult{}, &mountFailure{"SHARE_UNMOUNT_FAILED", "无法卸载 CIFS 共享目录。"}
				}
			}
		}
	}

	// 清理空的 MyNet/<vip>/<share> 与 MyNet/<vip> 挂载点目录（仅限 root 内）
	cleaned := false
	cleanRoot := filepath.Clean(root)
	if resolvedPath != "" && strings.HasPrefix(filepath.Clean(resolvedPath), cleanRoot+"/") {
		if err := os.Remove(resolvedPath); err == nil {
			cleaned = true
		}
		parent := filepath.Dir(filepath.Clean(resolvedPath))
		if parent != cleanRoot && strings.HasPrefix(parent, cleanRoot+"/") {
			_ = os.Remove(parent)
		}
	}

	return ShareUnmountResult{
		Unmounted: true,
		Cleaned:   cleaned,
		VIP:       vip,
		ShareName: shareName,
		Path:      resolvedPath,
	}, nil
}

// The anchor is scoped to the overlay destination. Never reload the system ruleset.
const shareAnchor = "com.apple/mynet-share"

func macShareFilter(vip string, ips []string) error {
	status, err := exec.Command("/sbin/pfctl", "-si").Output()
	if err != nil || !strings.Contains(string(status), "Status: Enabled") {
		return os.ErrPermission
	}
	rules, err := exec.Command("/sbin/pfctl", "-sr").Output()
	if err != nil || !strings.Contains("\n"+string(rules), "\n"+`anchor "com.apple/*"`) {
		return os.ErrPermission
	}
	cmd := exec.Command("/sbin/pfctl", "-a", shareAnchor, "-f", "-")
	cmd.Stdin = strings.NewReader("table <mynet_peers> const { " + strings.Join(ips, ", ") + " }\nblock drop in quick inet proto tcp from ! <mynet_peers> to " + vip + " port 445\n")
	return cmd.Run()
}
func clearMacShareFilter() { _ = exec.Command("/sbin/pfctl", "-a", shareAnchor, "-F", "all").Run() }
