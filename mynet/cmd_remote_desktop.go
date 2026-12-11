package mynet

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// RemoteDesktopState 记录当前被控端临时放行的远程桌面会话（落在 $MYNET_HOME/var/remote_desktop.json）。
type RemoteDesktopState struct {
	Active    bool   `json:"active"`
	SessionID string `json:"session_id,omitempty"`
	PeerVIP   string `json:"peer_vip,omitempty"`
	Protocol  string `json:"protocol"`
	Port      int    `json:"port"`
	Available bool   `json:"available"`
	ErrorCode string `json:"error_code,omitempty"`
	Guidance  string `json:"guidance,omitempty"`
	StartedAt string `json:"started_at,omitempty"`
}

func remoteDesktopStatePath() string {
	home := os.Getenv("MYNET_HOME")
	if strings.TrimSpace(home) == "" {
		home = "."
	}
	return filepath.Join(home, "var", "remote_desktop.json")
}

func defaultRemoteProtoPort() (string, int) {
	if runtime.GOOS == "windows" {
		return "rdp", 3389
	}
	return "vnc", 5900
}

func loadRemoteDesktopState() RemoteDesktopState {
	proto, port := defaultRemoteProtoPort()
	st := RemoteDesktopState{
		Protocol: proto,
		Port:     port,
	}
	if raw, err := os.ReadFile(remoteDesktopStatePath()); err == nil {
		_ = json.Unmarshal(raw, &st)
	}
	if st.Protocol == "" {
		st.Protocol = proto
	}
	if st.Port <= 0 {
		st.Port = port
	}
	avail, code, guidance := probeRemoteDesktopCapability()
	st.Available = avail
	if !avail && st.ErrorCode == "" {
		st.ErrorCode = code
		st.Guidance = guidance
	}
	return st
}

func saveRemoteDesktopState(st RemoteDesktopState) error {
	p := remoteDesktopStatePath()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, data, 0o600)
}

func probeRemoteDesktopCapability() (bool, string, string) {
	switch runtime.GOOS {
	case "darwin":
		if err := exec.Command("launchctl", "print", "system/com.apple.screensharing").Run(); err != nil {
			return false, "MACOS_SCREEN_SHARING_REQUIRED",
				"请在「系统设置 → 通用 → 共享 → 屏幕共享」中开启屏幕共享后再同意远程访问。"
		}
		return true, "", ""
	case "windows":
		return true, "", ""
	default:
		for _, bin := range []string{"xrdp", "wayvnc", "x11vnc"} {
			if _, err := exec.LookPath(bin); err == nil {
				return true, "", ""
			}
		}
		return false, "LINUX_REMOTE_DESKTOP_UNAVAILABLE",
			"未检测到本地远程桌面服务（xrdp / wayvnc / x11vnc），请先安装并启用其一。"
	}
}

// cmdRemoteDesktop 实现 M4 远程桌面执行器：
//
//	mynet remote-desktop status [--json]
//	mynet remote-desktop start --peer-vip VIP [--port N] [--session-id ID]
//	mynet remote-desktop stop [--session-id ID]
//	mynet remote-desktop open --vip VIP [--port N] [--protocol vnc|rdp]
func cmdRemoteDesktop(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: mynet remote-desktop status|start|stop|open ...")
		return 2
	}
	switch args[0] {
	case "status":
		printShareJSON(loadRemoteDesktopState())
		return 0

	case "start":
		return cmdRemoteDesktopStart(args[1:])

	case "stop":
		return cmdRemoteDesktopStop(args[1:])

	case "open":
		return cmdRemoteDesktopOpen(args[1:])

	default:
		fmt.Fprintf(os.Stderr, "未知 remote-desktop 子命令: %s\n", args[0])
		return 2
	}
}

func cmdRemoteDesktopStart(args []string) int {
	proto, port := defaultRemoteProtoPort()
	var peerVIP, sessionID string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--peer-vip":
			if i+1 < len(args) {
				peerVIP = strings.TrimSpace(args[i+1])
				i++
			}
		case "--session-id":
			if i+1 < len(args) {
				sessionID = strings.TrimSpace(args[i+1])
				i++
			}
		case "--port":
			if i+1 < len(args) {
				if p, err := strconv.Atoi(strings.TrimSpace(args[i+1])); err == nil && p > 0 && p <= 65535 {
					port = p
				}
				i++
			}
		}
	}
	if peerVIP != "" && net.ParseIP(peerVIP) == nil {
		fmt.Fprintln(os.Stderr, "无效的对端虚拟 IP")
		return 2
	}

	avail, code, guidance := probeRemoteDesktopCapability()
	st := RemoteDesktopState{
		Active:    avail,
		SessionID: sessionID,
		PeerVIP:   peerVIP,
		Protocol:  proto,
		Port:      port,
		Available: avail,
		ErrorCode: code,
		Guidance:  guidance,
		StartedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if !avail {
		_ = saveRemoteDesktopState(st)
		printShareJSON(st)
		return 1
	}

	if runtime.GOOS == "windows" && peerVIP != "" {
		_ = exec.Command("netsh", "advfirewall", "firewall", "add", "rule",
			"name=MyNetRemoteDesktopTemp",
			"dir=in", "action=allow", "protocol=TCP",
			fmt.Sprintf("localport=%d", port),
			"remoteip="+peerVIP,
		).Run()
	}

	_ = saveRemoteDesktopState(st)
	printShareJSON(st)
	return 0
}

func cmdRemoteDesktopStop(_ []string) int {
	prev := loadRemoteDesktopState()
	proto, port := defaultRemoteProtoPort()
	if runtime.GOOS == "windows" {
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=MyNetRemoteDesktopTemp").Run()
		if prev.PeerVIP != "" && net.ParseIP(prev.PeerVIP) != nil {
			ps := fmt.Sprintf(
				`$c = Get-NetTCPConnection -LocalPort %d -RemoteAddress '%s' -State Established -ErrorAction SilentlyContinue; `+
					`if ($c) { query session | ForEach-Object { if ($_ -match 'rdp-tcp#\d+\s+\S*\s+(\d+)') { tsdiscon $matches[1] } } }`,
				port, prev.PeerVIP,
			)
			_ = exec.Command("powershell", "-NoProfile", "-Command", ps).Run()
		}
	}
	st := RemoteDesktopState{
		Active:   false,
		Protocol: proto,
		Port:     port,
	}
	avail, code, guidance := probeRemoteDesktopCapability()
	st.Available = avail
	if !avail {
		st.ErrorCode = code
		st.Guidance = guidance
	}
	_ = saveRemoteDesktopState(st)
	printShareJSON(st)
	return 0
}

func cmdRemoteDesktopOpen(args []string) int {
	var vip, protocol string
	port := 0
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--vip":
			if i+1 < len(args) {
				vip = strings.TrimSpace(args[i+1])
				i++
			}
		case "--protocol":
			if i+1 < len(args) {
				protocol = strings.ToLower(strings.TrimSpace(args[i+1]))
				i++
			}
		case "--port":
			if i+1 < len(args) {
				if p, err := strconv.Atoi(strings.TrimSpace(args[i+1])); err == nil && p > 0 && p <= 65535 {
					port = p
				}
				i++
			}
		}
	}
	if net.ParseIP(vip) == nil {
		fmt.Fprintln(os.Stderr, "无效的目标虚拟 IP")
		return 2
	}
	if protocol != "rdp" && protocol != "vnc" {
		if port == 3389 {
			protocol = "rdp"
		} else {
			protocol = "vnc"
		}
	}
	if port <= 0 {
		if protocol == "rdp" {
			port = 3389
		} else {
			port = 5900
		}
	}

	target := fmt.Sprintf("%s://%s:%d", protocol, vip, port)
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		if protocol == "rdp" {
			rdpPath := filepath.Join(os.TempDir(), fmt.Sprintf("mynet-%s-%d.rdp", vip, port))
			rdpBody := fmt.Sprintf("full address:s:%s:%d\nprompt for credentials:i:1\n", vip, port)
			if err := os.WriteFile(rdpPath, []byte(rdpBody), 0o644); err != nil {
				fmt.Fprintf(os.Stderr, "生成 RDP 连接文件失败: %v\n", err)
				return 1
			}
			cmd = exec.Command("open", rdpPath)
		} else {
			cmd = exec.Command("open", target)
		}
	case "windows":
		if protocol == "rdp" {
			cmd = exec.Command("mstsc", fmt.Sprintf("/v:%s:%d", vip, port))
		} else {
			cmd = exec.Command("cmd", "/c", "start", "", target)
		}
	default:
		if protocol == "rdp" {
			if _, err := exec.LookPath("xfreerdp"); err == nil {
				cmd = exec.Command("xfreerdp", fmt.Sprintf("/v:%s:%d", vip, port))
			} else {
				cmd = exec.Command("xdg-open", target)
			}
		} else {
			cmd = exec.Command("xdg-open", target)
		}
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "拉起远程桌面客户端失败: %v\n", err)
		return 1
	}
	printShareJSON(map[string]any{
		"opened":   true,
		"vip":      vip,
		"port":     port,
		"protocol": protocol,
		"url":      target,
	})
	return 0
}
