package mynet

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// ShareConfig 持久化在 $MYNET_HOME/conf/local/share.json，记录本机共享文件夹配置与运行态。
type ShareConfig struct {
	Enabled      bool   `json:"enabled"`
	AllowFriends bool   `json:"allow_friends"`
	Path         string `json:"path"`
	ShareName    string `json:"share_name"`
	Username     string `json:"username"`
	BindVIP      string `json:"bind_vip,omitempty"`
	Running      bool   `json:"running"`
	ErrorCode    string `json:"error_code,omitempty"`
	Guidance     string `json:"guidance,omitempty"`
	UpdatedAt    string `json:"updated_at,omitempty"`
}

func shareConfigFilePath() string {
	home := os.Getenv("MYNET_HOME")
	if strings.TrimSpace(home) == "" {
		home = "."
	}
	return filepath.Join(home, "conf", "local", "share.json")
}

func defaultShareDir() string {
	home, err := os.UserHomeDir()
	if runtime.GOOS == "windows" && (err != nil || strings.TrimSpace(home) == "" || strings.Contains(strings.ToLower(home), "systemprofile")) {
		pub := strings.TrimSpace(os.Getenv("PUBLIC"))
		if pub == "" {
			pub = `C:\Users\Public`
		}
		return filepath.Join(pub, "MyNet 共享")
	}
	if err != nil || strings.TrimSpace(home) == "" {
		return filepath.Join(os.TempDir(), "MyNetShare")
	}
	return filepath.Join(home, "MyNet 共享")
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

// cmdShare 实现 M3 共享文件夹执行器：
//
//	mynet share status [--json]
//	mynet share config [--path DIR] [--enabled true|false] [--allow-friends true|false] [--share-name NAME]
//	mynet share serve start|stop [--vip VIP]
//	mynet share mount --vip VIP [--share NAME] [--user USER] [--pass PASS]
//	mynet share open
func cmdShare(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: mynet share status|config|serve|mount|open ...")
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

	case "open":
		return cmdShareOpen()

	default:
		fmt.Fprintf(os.Stderr, "未知 share 子命令: %s\n", args[0])
		return 2
	}
}

func cmdShareConfig(args []string) int {
	cfg := loadShareConfig()
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--path":
			if i+1 < len(args) {
				p := strings.TrimSpace(args[i+1])
				if strings.HasPrefix(p, "~/") {
					if home, err := os.UserHomeDir(); err == nil && home != "" {
						p = filepath.Join(home, p[2:])
					}
				}
				if p != "" {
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
	if err := os.MkdirAll(cfg.Path, 0o755); err != nil {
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

	cfg := loadShareConfig()
	switch action {
	case "stop":
		cfg.Enabled = false
		cfg.Running = false
		cfg.ErrorCode = ""
		cfg.Guidance = ""
		stopPlatformSMB(cfg)
		_ = saveShareConfig(cfg)
		printShareJSON(cfg)
		return 0

	case "start":
		// 安全红线（fail-closed）：必须提供合法的组网虚拟 IP，严禁无约束暴露到局域网/公网。
		if vip == "" {
			vip = cfg.BindVIP
		}
		if net.ParseIP(vip) == nil {
			cfg.Enabled = false
			cfg.Running = false
			cfg.ErrorCode = "SHARE_OVERLAY_VIP_REQUIRED"
			cfg.Guidance = "未检测到本机有效组网虚拟 IP，已按安全策略拒绝开启 SMB 共享（禁止裸露局域网）"
			_ = saveShareConfig(cfg)
			printShareJSON(cfg)
			return 1
		}
		if err := os.MkdirAll(cfg.Path, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "创建共享目录失败: %v\n", err)
			return 1
		}
		cfg.BindVIP = vip
		cfg.Enabled = true
		code, guidance, running, err := startPlatformSMB(cfg, vip)
		cfg.ErrorCode = code
		cfg.Guidance = guidance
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
	var vip, shareName, user, pass string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--vip":
			if i+1 < len(args) {
				vip = strings.TrimSpace(args[i+1])
				i++
			}
		case "--share":
			if i+1 < len(args) {
				shareName = sanitizeShareName(args[i+1])
				i++
			}
		case "--user":
			if i+1 < len(args) {
				user = strings.TrimSpace(args[i+1])
				i++
			}
		case "--pass":
			if i+1 < len(args) {
				pass = args[i+1]
				i++
			}
		}
	}
	if net.ParseIP(vip) == nil {
		fmt.Fprintln(os.Stderr, "无效的组网虚拟 IP")
		return 2
	}
	if shareName == "" {
		shareName = "MyNetShare"
	}

	smbURL := buildSMBURL(vip, shareName, user, pass)
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", smbURL)
	case "windows":
		unc := fmt.Sprintf(`\\%s\%s`, vip, shareName)
		if user != "" && pass != "" {
			_ = exec.Command("net", "use", unc, pass, "/user:"+user, "/persistent:no").Run()
		}
		cmd = exec.Command("explorer", unc)
	default:
		if _, err := exec.LookPath("gio"); err == nil {
			cmd = exec.Command("gio", "mount", smbURL)
		} else {
			cmd = exec.Command("xdg-open", smbURL)
		}
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "拉起系统文件挂载失败: %v\n", err)
		return 1
	}
	printShareJSON(map[string]any{
		"mounted":    true,
		"vip":        vip,
		"share_name": shareName,
		"url":        fmt.Sprintf("smb://%s/%s", vip, shareName),
	})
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
		return "", "", true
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
	switch runtime.GOOS {
	case "darwin":
		if err := exec.Command("launchctl", "print", "system/com.apple.smbd").Run(); err != nil {
			return "MACOS_SHARING_PERMISSION_REQUIRED",
				"macOS 系统文件共享未开启。请打开「系统设置 → 通用 → 共享 → 文件共享」启用后再重试。",
				false,
				fmt.Errorf("macos file sharing disabled")
		}
		// 仅在系统文件共享已开启时，尝试登记共享点（受 TCC 约束失败时降级提示引导）
		_ = exec.Command("sharing", "-a", cfg.Path, "-S", cfg.ShareName).Run()
		return "", "", true, nil

	case "windows":
		// 确保 NTFS 权限允许已登录用户读写（LocalSystem 创建的目录默认不含普通用户写权限）
		_ = exec.Command("icacls", cfg.Path, "/grant", "*S-1-1-0:(OI)(CI)M").Run()
		// 幂等重建：若同名共享已存在，先删再建，避免重复开启报 NET HELPMSG 2118 (exit 1)
		_ = exec.Command("net", "share", cfg.ShareName, "/DELETE", "/Y").Run()
		out, err := exec.Command("net", "share", fmt.Sprintf("%s=%s", cfg.ShareName, cfg.Path), "/GRANT:Everyone,CHANGE").CombinedOutput()
		if err != nil {
			return "WINDOWS_SHARE_FAILED", fmt.Sprintf("创建 Windows 共享失败: %s", strings.TrimSpace(string(out))), false, err
		}
		// 放行组网虚拟 IP 上的 SMB 445 入站（仅限 localip=<vip>，不暴露公网/局域网其他口）
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=MyNetShareTemp").Run()
		if vip != "" {
			_ = exec.Command("netsh", "advfirewall", "firewall", "add", "rule",
				"name=MyNetShareTemp",
				"dir=in", "action=allow", "protocol=TCP", "localport=445",
				"localip="+vip,
			).Run()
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
read only = no
valid users = %s
`, vip, cfg.ShareName, cfg.Path, cfg.Username)
		if err := os.WriteFile(smbConf, []byte(confContent), 0o600); err != nil {
			return "LINUX_SMB_CONF_FAILED", err.Error(), false, err
		}
		if err := exec.Command(smbdBin, "-s", smbConf).Start(); err != nil {
			return "LINUX_SMBD_START_FAILED", err.Error(), false, err
		}
		return "", "", true, nil
	}
}

func stopPlatformSMB(cfg ShareConfig) {
	switch runtime.GOOS {
	case "darwin":
		_ = exec.Command("sharing", "-r", cfg.ShareName).Run()
	case "windows":
		_ = exec.Command("net", "share", cfg.ShareName, "/DELETE", "/Y").Run()
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=MyNetShareTemp").Run()
	default:
		_ = exec.Command("pkill", "-f", "smb-mynet.conf").Run()
	}
}

func cmdShareOpen() int {
	cfg := loadShareConfig()
	if err := os.MkdirAll(cfg.Path, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "创建共享目录失败: %v\n", err)
		return 1
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		if os.Geteuid() == 0 {
			if cuBytes, err := exec.Command("stat", "-f%Su", "/dev/console").Output(); err == nil {
				cu := strings.TrimSpace(string(cuBytes))
				if cu != "" && cu != "root" {
					cmd = exec.Command("su", "-", cu, "-c", `open "$1"`, "--", cfg.Path)
				}
			}
		}
		if cmd == nil {
			cmd = exec.Command("open", cfg.Path)
		}
	case "windows":
		cmd = exec.Command("explorer", cfg.Path)
	default:
		cmd = exec.Command("xdg-open", cfg.Path)
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "打开共享目录失败: %v\n", err)
		return 1
	}
	printShareJSON(map[string]any{
		"opened": true,
		"path":   cfg.Path,
	})
	return 0
}

func randomShareToken() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
