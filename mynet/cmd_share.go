package mynet

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// ShareConfig 持久化在 $MYNET_HOME/conf/local/share.json，记录本机共享文件夹配置与运行态。
type ShareConfig struct {
	Enabled      bool     `json:"enabled"`
	Writable     bool     `json:"writable"`
	AllowedIPs   []string `json:"allowed_ips"`
	AllowFriends bool     `json:"allow_friends"`
	Path         string   `json:"path"`
	ShareName    string   `json:"share_name"`
	Username     string   `json:"username"`
	BindVIP      string   `json:"bind_vip,omitempty"`
	Running      bool     `json:"running"`
	ErrorCode    string   `json:"error_code,omitempty"`
	Guidance     string   `json:"guidance,omitempty"`
	UpdatedAt    string   `json:"updated_at,omitempty"`
}

func shareConfigFilePath() string {
	home := os.Getenv("MYNET_HOME")
	if strings.TrimSpace(home) == "" {
		home = "."
	}
	return filepath.Join(home, "conf", "local", "share.json")
}

func loadShareConfig() ShareConfig {
	cfg := ShareConfig{
		Enabled:      false,
		AllowFriends: true,
		Path:         defaultShareDir(),
		ShareName:    "MyNetShare",
		Username:     "mynetshare",
	}
	raw, err := os.ReadFile(shareConfigFilePath())
	if err == nil {
		_ = json.Unmarshal(raw, &cfg)
	}
	if strings.TrimSpace(cfg.Path) == "" {
		cfg.Path = defaultShareDir()
	}
	if strings.TrimSpace(cfg.ShareName) == "" {
		cfg.ShareName = "MyNetShare"
	}
	if strings.TrimSpace(cfg.Username) == "" {
		cfg.Username = "mynetshare"
	}
	return cfg
}

func saveShareConfig(cfg ShareConfig) error {
	cfg.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	p := shareConfigFilePath()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, data, 0o600)
}

func printShareJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// cmdShare 实现共享文件夹执行器：
//
//	mynet share status [--json]
//	mynet share config [--path DIR] [--writable true|false] [--allowed-ips IP,IP] [--enabled true|false] [--allow-friends true|false] [--share-name NAME]
//	mynet share serve start|stop [--vip VIP]
//	mynet share mount --vip VIP [--share NAME] [--user USER] [--pass PASS | --creds-stdin]
//	mynet share mounts
//	mynet share unmount [--vip VIP] [--share NAME] [--path PATH]
//	mynet share open
func cmdShare(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: mynet share status|config|serve|mount|mounts|unmount|open ...")
		return 2
	}
	switch args[0] {
	case "status":
		cfg := loadShareConfig()
		cfg.ErrorCode, cfg.Guidance, cfg.Running = probeShareRuntime(cfg)
		printShareJSON(cfg)
		return 0

	case "config":
		return cmdShareConfig(args[1:])

	case "serve":
		return cmdShareServe(args[1:])

	case "mount":
		return cmdShareMount(args[1:])

	case "mounts":
		return cmdShareMounts()

	case "unmount":
		return cmdShareUnmount(args[1:])

	case "open":
		return cmdShareOpen()

	default:
		fmt.Fprintf(os.Stderr, "未知 share 子命令: %s\n", args[0])
		return 2
	}
}

func cmdShareConfig(args []string) int {
	user, userErr := shareDesktopUserFn()
	if userErr != nil {
		printShareJSON(shareOpenResult{ErrorCode: "SHARE_NO_DESKTOP_SESSION"})
		return 1
	}
	cfg := loadShareConfig()
	if cfg.Running {
		cfg.ErrorCode = "SHARE_BUSY"
		cfg.Guidance = "请先停止共享再修改设置"
		printShareJSON(cfg)
		return 1
	}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--path":
			if i+1 < len(args) {
				p := strings.TrimSpace(args[i+1])
				if p != "" {
					if user.HomeDir != "" {
						p = expandSharePathForUser(p, user)
					} else if strings.HasPrefix(p, "~/") {
						if home, err := os.UserHomeDir(); err == nil && home != "" {
							p = filepath.Join(home, p[2:])
						}
					}
					cfg.Path = filepath.Clean(p)
				}
				i++
			}
		case "--share-name":
			if i+1 < len(args) {
				if v := sanitizeShareName(args[i+1]); v != "" {
					cfg.ShareName = v
				}
				i++
			}
		case "--writable":
			if i+1 >= len(args) {
				return 2
			}
			i++
			cfg.Writable = args[i] == "true"
		case "--allowed-ips":
			if i+1 >= len(args) {
				return 2
			}
			i++
			cfg.AllowedIPs = nil
			if args[i] != "" {
				cfg.AllowedIPs = strings.Split(args[i], ",")
			}
			for _, ip := range cfg.AllowedIPs {
				if !validPeer(ip) {
					return 2
				}
			}
		case "--enabled":
			if i+1 < len(args) {
				cfg.Enabled = strings.EqualFold(args[i+1], "true") || args[i+1] == "1"
				i++
			}
		case "--allow-friends":
			if i+1 < len(args) {
				cfg.AllowFriends = strings.EqualFold(args[i+1], "true") || args[i+1] == "1"
				i++
			}
		}
	}
	if err := shareEnsureDirFn(cfg.Path, user); err != nil {
		fmt.Fprintf(os.Stderr, "创建共享目录失败: %v\n", err)
		return 1
	}
	if err := saveShareConfig(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "保存共享配置失败: %v\n", err)
		return 1
	}
	printShareJSON(cfg)
	return 0
}

func cmdShareServe(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: mynet share serve start|stop [--vip VIP]")
		return 2
	}
	action := strings.ToLower(strings.TrimSpace(args[0]))
	vip := ""
	for i := 1; i < len(args); i++ {
		if args[i] == "--vip" && i+1 < len(args) {
			vip = strings.TrimSpace(args[i+1])
			i++
		}
	}

	user, userErr := shareDesktopUserFn()
	cfg := loadShareConfig()
	if user.HomeDir != "" {
		cfg.Path = expandSharePathForUser(cfg.Path, user)
	}
	switch action {
	case "stop":
		if !cfg.Running && !cfg.Enabled {
			printShareJSON(cfg)
			return 0
		}
		if err := stopPlatformSMB(cfg); err != nil {
			cfg.ErrorCode = "SHARE_STOP_FAILED"
			cfg.Guidance = "无法确认系统共享已停止，请检查系统共享设置"
			printShareJSON(cfg)
			return 1
		}
		cfg.Enabled = false
		cfg.Running = false
		cfg.ErrorCode = ""
		cfg.Guidance = ""
		if err := saveShareConfig(cfg); err != nil {
			return 1
		}
		printShareJSON(cfg)
		return 0

	case "start":
		if cfg.Running {
			printShareJSON(cfg)
			return 0
		}
		if userErr != nil {
			printShareJSON(shareOpenResult{ErrorCode: "SHARE_NO_DESKTOP_SESSION"})
			return 1
		}
		// 安全红线（fail-closed）：必须提供合法的组网虚拟 IP，严禁无约束暴露到局域网/公网。
		if vip == "" {
			vip = cfg.BindVIP
		}
		if !validPeer(vip) {
			cfg.Enabled = false
			cfg.Running = false
			cfg.ErrorCode = "SHARE_OVERLAY_VIP_REQUIRED"
			cfg.Guidance = "未检测到本机有效组网虚拟 IP，已按安全策略拒绝开启 SMB 共享（禁止裸露局域网）"
			_ = saveShareConfig(cfg)
			printShareJSON(cfg)
			return 1
		}
		if err := shareEnsureDirFn(cfg.Path, user); err != nil {
			fmt.Fprintf(os.Stderr, "创建共享目录失败: %v\n", err)
			return 1
		}
		cfg.BindVIP = vip
		code, guidance, running, err := startPlatformSMB(cfg, vip)
		cfg.ErrorCode = code
		cfg.Guidance = guidance
		cfg.Enabled = running
		cfg.Running = running
		_ = saveShareConfig(cfg)
		printShareJSON(cfg)
		if err != nil {
			return 1
		}
		return 0

	default:
		fmt.Fprintf(os.Stderr, "未知 share serve 动作: %s\n", action)
		return 2
	}
}

func cmdShareMount(args []string) int {
	var vip, shareName, username, pass string
	credsStdin := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--vip":
			if i+1 < len(args) {
				vip = strings.TrimSpace(args[i+1])
				i++
			}
		case "--share":
			if i+1 < len(args) {
				shareName = strings.TrimSpace(args[i+1])
				i++
			}
		case "--user":
			if i+1 < len(args) {
				username = strings.TrimSpace(args[i+1])
				i++
			}
		case "--pass":
			if i+1 < len(args) {
				pass = args[i+1]
				i++
			}
		case "--creds-stdin":
			credsStdin = true
		}
	}
	if credsStdin {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 16*1024))
		if err != nil {
			printShareJSON(map[string]any{"mounted": false, "error_code": "SHARE_INVALID_CREDS", "guidance": "无法读取凭据输入。"})
			return 1
		}
		var creds struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.Unmarshal(raw, &creds); err != nil {
			printShareJSON(map[string]any{"mounted": false, "error_code": "SHARE_INVALID_CREDS", "guidance": "凭据格式无效。"})
			return 1
		}
		if strings.TrimSpace(creds.Username) != "" {
			username = strings.TrimSpace(creds.Username)
		}
		if creds.Password != "" {
			pass = creds.Password
		}
	}
	if strings.EqualFold(username, "mynetshare") && pass == "" {
		username = ""
	}
	if !validPeer(vip) {
		fmt.Fprintln(os.Stderr, "无效的组网虚拟 IP")
		return 2
	}
	if shareName == "" {
		shareName = "MyNetShare"
	}

	desktop, err := shareDesktopUserFn()
	var res ShareMountResult
	if err == nil {
		res, err = mountPeerDirectory(desktop, vip, shareName, username, pass)
	}
	if err != nil {
		failure := describeMountFailure(err)
		printShareJSON(map[string]any{"mounted": false, "error_code": failure.code, "guidance": failure.guidance})
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), shareOpenTimeout)
	defer cancel()
	_, _, openErr := runShareOpenCommand(ctx, desktop, res.Path)
	guidance := ""
	if openErr != nil {
		guidance = "已挂载，请手动打开 " + res.Path
	}
	printShareJSON(map[string]any{
		"mounted":    true,
		"path":       res.Path,
		"backend":    res.Backend,
		"guidance":   guidance,
		"vip":        vip,
		"share_name": shareName,
		"url":        fmt.Sprintf("smb://%s/%s", vip, shareName),
	})
	return 0
}

func cmdShareMounts() int {
	desktop, err := shareDesktopUserFn()
	if err != nil {
		printShareJSON(map[string]any{"items": []ShareMountEntry{}, "error_code": "SHARE_NO_DESKTOP_SESSION", "guidance": "未检测到可用的桌面会话"})
		return 1
	}
	items, err := listMountedShares(desktop)
	if err != nil {
		failure := describeMountFailure(err)
		printShareJSON(map[string]any{"items": []ShareMountEntry{}, "error_code": failure.code, "guidance": failure.guidance})
		return 1
	}
	if items == nil {
		items = []ShareMountEntry{}
	}
	printShareJSON(map[string]any{"items": items})
	return 0
}

func cmdShareUnmount(args []string) int {
	var vip, shareName, targetPath string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--vip":
			if i+1 < len(args) {
				vip = strings.TrimSpace(args[i+1])
				i++
			}
		case "--share":
			if i+1 < len(args) {
				shareName = strings.TrimSpace(args[i+1])
				i++
			}
		case "--path":
			if i+1 < len(args) {
				targetPath = strings.TrimSpace(args[i+1])
				i++
			}
		}
	}
	if vip == "" && targetPath == "" {
		fmt.Fprintln(os.Stderr, "用法: mynet share unmount [--vip VIP] [--share NAME] [--path PATH]")
		return 2
	}
	if vip != "" && !validPeer(vip) {
		fmt.Fprintln(os.Stderr, "无效的组网虚拟 IP")
		return 2
	}
	desktop, err := shareDesktopUserFn()
	if err != nil {
		printShareJSON(ShareUnmountResult{Unmounted: false, ErrorCode: "SHARE_NO_DESKTOP_SESSION", Guidance: "未检测到可用的桌面会话"})
		return 1
	}
	res, err := unmountPeerDirectory(desktop, vip, shareName, targetPath)
	if err != nil {
		failure := describeMountFailure(err)
		printShareJSON(ShareUnmountResult{Unmounted: false, VIP: vip, ShareName: shareName, Path: targetPath, ErrorCode: failure.code, Guidance: failure.guidance})
		return 1
	}
	printShareJSON(res)
	return 0
}

func buildSMBURL(vip, shareName, user, pass string) string {
	u := &url.URL{
		Scheme: "smb",
		Host:   vip,
		Path:   "/" + shareName,
	}
	if user != "" {
		if pass != "" {
			u.User = url.UserPassword(user, pass)
		} else {
			u.User = url.User(user)
		}
	}
	return u.String()
}

func sanitizeShareName(raw string) string {
	raw = strings.TrimSpace(raw)
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func probeShareRuntime(cfg ShareConfig) (string, string, bool) {
	if !cfg.Enabled {
		return "", "", false
	}
	switch runtime.GOOS {
	case "darwin":
		if err := exec.Command("launchctl", "print", "system/com.apple.smbd").Run(); err != nil {
			return "MACOS_SHARING_PERMISSION_REQUIRED",
				"请在「系统设置 → 通用 → 共享 → 文件共享」中开启文件共享，并将共享目录添加到共享列表。",
				false
		}
		return "", "", cfg.Running
	case "linux":
		if _, err := exec.LookPath("smbd"); err != nil {
			return "LINUX_SMBD_NOT_INSTALLED",
				"本机未安装 Samba 服务（smbd），请先安装 samba 后再开启共享文件夹。",
				false
		}
		return "", "", cfg.Running
	default:
		return "", "", cfg.Running
	}
}

func startPlatformSMB(cfg ShareConfig, vip string) (string, string, bool, error) {
	if len(cfg.AllowedIPs) == 0 {
		return "SHARE_IP_REQUIRED", "请先指定授权 IP", false, os.ErrPermission
	}
	for _, ip := range cfg.AllowedIPs {
		if !validPeer(ip) || ip == vip {
			return "SHARE_IP_INVALID", "请填写其他设备的组网 IP", false, os.ErrPermission
		}
	}
	if strings.ContainsAny(cfg.Path, "\r\n") || cfg.ShareName == "" || sanitizeShareName(cfg.ShareName) != cfg.ShareName {
		return "SHARE_INVALID", "共享配置无效", false, os.ErrInvalid
	}
	ro, win, linux := "1", "READ", "yes"
	if cfg.Writable {
		ro, win, linux = "0", "CHANGE", "no"
	}
	switch runtime.GOOS {
	case "darwin":
		if err := exec.Command("launchctl", "print", "system/com.apple.smbd").Run(); err != nil {
			return "MACOS_SHARING_PERMISSION_REQUIRED",
				"macOS 系统文件共享未开启。请打开「系统设置 → 通用 → 共享 → 文件共享」启用后再重试。",
				false,
				fmt.Errorf("macos file sharing disabled")
		}
		if err := macShareFilter(vip, cfg.AllowedIPs); err != nil {
			return "SHARE_FILTER_FAILED", "请先启用系统 PF 并确认允许加载共享规则", false, err
		}
		if err := exec.Command("sharing", "-a", cfg.Path, "-n", cfg.ShareName, "-S", cfg.ShareName, "-R", ro, "-g", "000").Run(); err != nil {
			clearMacShareFilter()
			return "MACOS_SHARE_FAILED", "无法登记 SMB 共享点", false, err
		}
		return "", "", true, nil
	case "windows":
		out, err := exec.Command("net", "share", fmt.Sprintf("%s=%s", cfg.ShareName, cfg.Path), "/GRANT:Everyone,"+win).CombinedOutput()
		if err != nil {
			return "WINDOWS_SHARE_FAILED", fmt.Sprintf("创建 Windows 共享失败: %s", strings.TrimSpace(string(out))), false, err
		}
		// 放行组网虚拟 IP 上的 SMB 445 入站（仅限 localip=<vip>，不暴露公网/局域网其他口）
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=MyNetShareTemp").Run()
		if vip != "" {
			if err := exec.Command("netsh", "advfirewall", "firewall", "add", "rule",
				"name=MyNetShareTemp",
				"dir=in", "action=allow", "protocol=TCP", "localport=445",
				"localip="+vip, "remoteip="+strings.Join(cfg.AllowedIPs, ","),
			).Run(); err != nil {
				stopPlatformSMB(cfg)
				return "SHARE_FILTER_FAILED", "防火墙配置失败", false, err
			}
		}
		return "", "", true, nil

	default:
		smbdBin, err := exec.LookPath("smbd")
		if err != nil {
			return "LINUX_SMBD_NOT_INSTALLED", "未找到 smbd，请先安装 samba / samba4-server。", false, err
		}
		// 严格只绑定组网虚拟 IP（bind interfaces only = yes）
		confDir := filepath.Dir(shareConfigFilePath())
		smbConf := filepath.Join(confDir, "smb-mynet.conf")
		forceUserLine := ""
		if desktop, derr := shareDesktopUserFn(); derr == nil && desktop.Username != "" && desktop.Username != "root" {
			forceUserLine = "force user = " + desktop.Username + "\n"
		}
		confContent := fmt.Sprintf(`[global]
workgroup = WORKGROUP
server string = MyNet Share
bind interfaces only = yes
interfaces = %s/32
security = user
map to guest = Bad User
log file = /tmp/mynet-smbd.log

[%s]
path = %s
browseable = yes
read only = %s
guest ok = yes
%shosts allow = %s
hosts deny = ALL
follow symlinks = no
`, vip, cfg.ShareName, cfg.Path, linux, forceUserLine, strings.Join(cfg.AllowedIPs, " "))
		if err := os.WriteFile(smbConf, []byte(confContent), 0o600); err != nil {
			return "LINUX_SMB_CONF_FAILED", err.Error(), false, err
		}
		if err := exec.Command(smbdBin, "-s", smbConf).Start(); err != nil {
			return "LINUX_SMBD_START_FAILED", err.Error(), false, err
		}
		return "", "", true, nil
	}
}

// Older installations use the directory basename as the record name.
func macShareRecord(raw []byte, cfg ShareConfig) (string, error) {
	var records map[string]struct {
		Path string `json:"path"`
		Name string `json:"smb_name"`
	}
	if err := json.Unmarshal(raw, &records); err != nil {
		return "", err
	}
	if records == nil {
		return "", os.ErrInvalid
	}
	for record, entry := range records {
		if strings.EqualFold(entry.Name, cfg.ShareName) {
			if filepath.Clean(entry.Path) != filepath.Clean(cfg.Path) || record == "" {
				return "", os.ErrPermission
			}
			return record, nil
		}
	}
	return "", nil
}

func lookupMacShare(cfg ShareConfig) (string, error) {
	raw, err := exec.Command("/usr/sbin/sharing", "-l", "-f", "json").Output()
	if err != nil {
		return "", err
	}
	return macShareRecord(raw, cfg)
}

func stopPlatformSMB(cfg ShareConfig) error {
	switch runtime.GOOS {
	case "darwin":
		record, err := lookupMacShare(cfg)
		if err != nil {
			return err
		}
		if record != "" {
			if err := exec.Command("/usr/sbin/sharing", "-r", record).Run(); err != nil {
				return err
			}
			if remaining, err := lookupMacShare(cfg); err != nil || remaining != "" {
				return os.ErrPermission
			}
		}
		clearMacShareFilter()
	case "windows":
		if err := exec.Command("net", "share", cfg.ShareName, "/DELETE", "/Y").Run(); err != nil {
			return err
		}
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=MyNetShareTemp").Run()
	default:
		return exec.Command("pkill", "-f", "smb-mynet.conf").Run()
	}
	return nil
}

type shareDesktopUser struct {
	Documents      string
	Username       string
	HomeDir        string
	UID            string
	GID            string
	Display        string
	WaylandDisplay string
	DBusAddress    string
}

type shareOpenResult struct {
	Opened          bool   `json:"opened"`
	LaunchRequested bool   `json:"launch_requested,omitempty"`
	Path            string `json:"path,omitempty"`
	ErrorCode       string `json:"error_code,omitempty"`
	Message         string `json:"message,omitempty"`
	Retryable       bool   `json:"retryable,omitempty"`
}

var (
	shareOpenTimeout      = 5 * time.Second
	shareDesktopUserFn    = resolveShareDesktopUser
	shareOpenExecRunnerFn = runShareOpenCommand
	shareEnsureDirFn      = ensureShareDirForUser
)

// parseDSCLHomeDir 解析 macOS `dscl . -read /Users/<u?> NFSHomeDirectory` 输出，
// 完整保留包含空格的 Home 目录路径。
func parseDSCLHomeDir(output string) string {
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "NFSHomeDirectory:") {
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "NFSHomeDirectory:"))
			if val != "" {
				return val
			}
		}
	}
	return ""
}

func resolveLinuxDesktopUserAsRoot() (shareDesktopUser, error) {
	var username string
	// 1. 优先从 loginctl 查找活跃图形桌面会话
	if out, err := exec.Command("loginctl", "list-sessions", "--no-legend").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 3 && fields[2] != "root" && fields[2] != "gdm" && fields[2] != "sddm" && fields[2] != "lightdm" {
				username = fields[2]
				break
			}
		}
	}
	// 2. 回退到 SUDO_USER
	if username == "" {
		if su := strings.TrimSpace(os.Getenv("SUDO_USER")); su != "" && su != "root" {
			username = su
		}
	}
	// 3. 回退到扫描 /run/user/<uid>
	if username == "" {
		if entries, err := os.ReadDir("/run/user"); err == nil {
			for _, e := range entries {
				uidNum, err := strconv.Atoi(e.Name())
				if err != nil || uidNum < 1000 {
					continue
				}
				if uObj, err := user.LookupId(e.Name()); err == nil && uObj.Username != "root" {
					username = uObj.Username
					break
				}
			}
		}
	}
	if username == "" {
		return shareDesktopUser{}, errors.New("SHARE_NO_DESKTOP_SESSION")
	}
	uObj, err := user.Lookup(username)
	if err != nil || !filepath.IsAbs(uObj.HomeDir) || filepath.Clean(uObj.HomeDir) == "/" {
		return shareDesktopUser{}, errors.New("SHARE_NO_DESKTOP_SESSION")
	}
	desktop := shareDesktopUser{
		Username: uObj.Username,
		HomeDir:  uObj.HomeDir,
		UID:      uObj.Uid,
		GID:      uObj.Gid,
	}
	busPath := filepath.Join("/run/user", uObj.Uid, "bus")
	if _, err := os.Stat(busPath); err == nil {
		desktop.DBusAddress = "unix:path=" + busPath
	}
	if d := os.Getenv("DISPLAY"); d != "" {
		desktop.Display = d
	} else if _, err := os.Stat("/tmp/.X11-unix/X0"); err == nil {
		desktop.Display = ":0"
	}
	if wd := os.Getenv("WAYLAND_DISPLAY"); wd != "" {
		desktop.WaylandDisplay = wd
	} else if _, err := os.Stat(filepath.Join("/run/user", uObj.Uid, "wayland-0")); err == nil {
		desktop.WaylandDisplay = "wayland-0"
	}
	return desktop, nil
}

func resolveShareDesktopUser() (shareDesktopUser, error) {
	if runtime.GOOS == "windows" {
		return windowsDesktop()
	}
	if runtime.GOOS == "darwin" && os.Geteuid() == 0 {
		cuBytes, err := exec.Command("stat", "-f%Su", "/dev/console").Output()
		if err != nil {
			return shareDesktopUser{}, errors.New("SHARE_NO_DESKTOP_SESSION")
		}
		cu := strings.TrimSpace(string(cuBytes))
		if cu == "" || cu == "root" || cu == "_windowserver" || cu == "loginwindow" {
			return shareDesktopUser{}, errors.New("SHARE_NO_DESKTOP_SESSION")
		}
		home := ""
		if out, err := exec.Command("dscl", ".", "-read", "/Users/"+cu, "NFSHomeDirectory").Output(); err == nil {
			home = parseDSCLHomeDir(string(out))
		}
		if !filepath.IsAbs(home) || filepath.Clean(home) == "/" {
			return shareDesktopUser{}, errors.New("SHARE_NO_DESKTOP_SESSION")
		}
		return shareDesktopUser{Username: cu, HomeDir: home}, nil
	}
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		return resolveLinuxDesktopUserAsRoot()
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return shareDesktopUser{}, errors.New("SHARE_NO_DESKTOP_SESSION")
	}
	uid := strconv.Itoa(os.Getuid())
	gid := strconv.Itoa(os.Getgid())
	desktop := shareDesktopUser{
		Username:       os.Getenv("USER"),
		HomeDir:        home,
		UID:            uid,
		GID:            gid,
		Display:        os.Getenv("DISPLAY"),
		WaylandDisplay: os.Getenv("WAYLAND_DISPLAY"),
		DBusAddress:    os.Getenv("DBUS_SESSION_BUS_ADDRESS"),
	}
	if runtime.GOOS == "linux" && desktop.DBusAddress == "" {
		busPath := filepath.Join("/run/user", uid, "bus")
		if _, err := os.Stat(busPath); err == nil {
			desktop.DBusAddress = "unix:path=" + busPath
		}
	}
	return desktop, nil
}

// Existing directories must retain their owner and mode. Never create as root
// and then transfer ownership of a path supplied by the client.
func ensureShareDirForUser(dir string, user shareDesktopUser) error {
	dir = filepath.Clean(dir)
	if !filepath.IsAbs(dir) || filepath.Dir(dir) == dir {
		return os.ErrPermission
	}
	if info, err := os.Lstat(dir); err == nil {
		if !info.IsDir() {
			return os.ErrPermission
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if runtime.GOOS == "darwin" && os.Geteuid() == 0 {
		if user.Username == "" || user.Username == "root" || user.HomeDir == "" {
			return os.ErrPermission
		}
		if !strings.HasPrefix(dir, filepath.Clean(user.HomeDir)+"/") && !strings.HasPrefix(dir, "/Volumes/") {
			return os.ErrPermission
		}
		for parent := dir; parent != "/"; parent = filepath.Dir(parent) {
			if st, err := os.Lstat(parent); err == nil && st.Mode()&os.ModeSymlink != 0 {
				return os.ErrPermission
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), shareOpenTimeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/usr/bin/sudo", "-n", "-u", user.Username, "--", "/bin/sh", "-c",
			`umask 077; /bin/mkdir -p "$1" && test ! -L "$1" && test -r "$1" && test -w "$1" && test -x "$1"`, "share", dir)
		if err := cmd.Run(); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return os.ErrPermission
		}
		return nil
	}
	return os.MkdirAll(dir, 0755)
}

// Observe immediate errors without tying a long-lived file manager to the CLI context.
func observeShareLauncher(ctx context.Context, cmd *exec.Cmd) (bool, bool, error) {
	if err := ctx.Err(); err != nil {
		return false, false, err
	}
	if err := cmd.Start(); err != nil {
		return false, false, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timer := time.NewTimer(350 * time.Millisecond)
	defer timer.Stop()
	select {
	case err := <-done:
		return false, err == nil, err
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		<-done
		return false, false, ctx.Err()
	case <-timer.C:
		return false, true, nil
	}
}

func runShareOpenCommand(ctx context.Context, user shareDesktopUser, dir string) (opened bool, launchRequested bool, err error) {
	switch runtime.GOOS {
	case "darwin":
		var cmd *exec.Cmd
		if os.Geteuid() == 0 {
			if strings.TrimSpace(user.Username) == "" || user.Username == "root" {
				return false, false, errors.New("SHARE_NO_DESKTOP_SESSION")
			}
			cmd = exec.CommandContext(ctx, "/usr/bin/sudo", "-n", "-u", user.Username, "--", "/usr/bin/open", "--", dir)
		} else {
			cmd = exec.CommandContext(ctx, "open", "--", dir)
		}
		if err := cmd.Run(); err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return false, false, context.DeadlineExceeded
			}
			return false, false, err
		}
		return true, false, nil

	case "windows":
		cmd := exec.Command("explorer", dir)
		done, err := prepareDesktopCommand(cmd)
		if err != nil {
			return false, false, err
		}
		defer done()
		return observeShareLauncher(ctx, cmd)
	default:
		if !linuxHasDesktopSession(user) {
			return false, false, errors.New("SHARE_NO_DESKTOP_SESSION")
		}
		if os.Geteuid() == 0 && (strings.TrimSpace(user.Username) == "" || user.Username == "root") {
			return false, false, errors.New("SHARE_NO_DESKTOP_SESSION")
		}
		return observeShareLauncher(ctx, linuxRunAsDesktop(ctx, user, "xdg-open", dir))
	}
}

func expandSharePathForUser(raw string, user shareDesktopUser) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return ""
	}
	if p == "~" && user.HomeDir != "" {
		return filepath.Clean(user.HomeDir)
	}
	if (strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`)) && user.HomeDir != "" {
		return filepath.Clean(filepath.Join(user.HomeDir, p[2:]))
	}
	return filepath.Clean(p)
}

func cmdShareOpen() int {
	user, err := shareDesktopUserFn()
	if err != nil {
		printShareJSON(shareOpenResult{
			Opened:    false,
			ErrorCode: "SHARE_NO_DESKTOP_SESSION",
			Message:   "未检测到可用的桌面会话，无法打开共享目录",
			Retryable: false,
		})
		return 1
	}

	cfg := loadShareConfig()
	target := expandSharePathForUser(cfg.Path, user)
	if target == "" {
		target = defaultShareDir()
	}

	if err := shareEnsureDirFn(target, user); err != nil {
		code := "SHARE_OPEN_FAILED"
		msg := "创建共享目录失败"
		if os.IsPermission(err) {
			code = "SHARE_PERMISSION_DENIED"
			msg = "没有权限访问或创建共享目录"
		}
		printShareJSON(shareOpenResult{
			Opened:    false,
			Path:      target,
			ErrorCode: code,
			Message:   msg,
			Retryable: false,
		})
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), shareOpenTimeout)
	defer cancel()

	opened, launchRequested, err := shareOpenExecRunnerFn(ctx, user, target)
	if err != nil {
		code := "SHARE_OPEN_FAILED"
		msg := "打开共享目录失败"
		retryable := true
		switch {
		case errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
			code = "SHARE_OPEN_TIMEOUT"
			msg = "打开共享目录超时，请稍后重试"
		case err.Error() == "SHARE_NO_DESKTOP_SESSION":
			code = "SHARE_NO_DESKTOP_SESSION"
			msg = "未检测到可用的桌面会话，无法打开共享目录"
			retryable = false
		case os.IsPermission(err) || err.Error() == "SHARE_PERMISSION_DENIED":
			code = "SHARE_PERMISSION_DENIED"
			msg = "没有权限打开共享目录"
			retryable = false
		}
		printShareJSON(shareOpenResult{
			Opened:    false,
			Path:      target,
			ErrorCode: code,
			Message:   msg,
			Retryable: retryable,
		})
		return 1
	}

	printShareJSON(shareOpenResult{
		Opened:          opened,
		LaunchRequested: launchRequested,
		Path:            target,
	})
	return 0
}

func randomShareToken() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
