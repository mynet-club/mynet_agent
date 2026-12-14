//go:build unix

package localapi

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// resolveLocalExecUser 解析执行本机 ssh/orb 子进程的非特权账户。
// 优先级：显式参数 local_user > MYNET_MCP_USER > SUDO_USER > macOS 当前桌面控制台用户。
func resolveLocalExecUser(explicit string) (string, error) {
	candidate := strings.TrimSpace(explicit)
	if candidate == "" {
		candidate = strings.TrimSpace(os.Getenv("MYNET_MCP_USER"))
	}
	if candidate == "" && os.Geteuid() == 0 {
		candidate = strings.TrimSpace(os.Getenv("SUDO_USER"))
	}
	if candidate == "" && os.Geteuid() == 0 && runtime.GOOS == "darwin" {
		if out, err := exec.Command("/usr/bin/stat", "-f", "%Su", "/dev/console").Output(); err == nil {
			u := strings.TrimSpace(string(out))
			if u != "" && u != "root" && u != "loginwindow" && !strings.HasPrefix(u, "_") {
				candidate = u
			}
		}
	}
	if candidate == "" || candidate == "root" {
		return "", nil
	}
	if !reSafeLocalUser.MatchString(candidate) {
		return "", fmt.Errorf("local_user 格式非法: %q", candidate)
	}
	return candidate, nil
}

// applyLocalExecUser 当当前进程为 root 且目标用户为非 root 时，降权运行 ssh/orb，
// 并设置 HOME/USER/LOGNAME 使 OpenSSH 与 OrbStack 读取该用户的 ~/.ssh 与 ~/.orbstack。
func applyLocalExecUser(cmd *exec.Cmd, explicit string) (string, error) {
	username, err := resolveLocalExecUser(explicit)
	if err != nil {
		return "", err
	}
	if username == "" {
		return "", nil
	}
	// 当前进程已非 root 时不做 setuid 切换，避免 EPERM；仅返回用户名用于日志。
	if os.Geteuid() != 0 {
		return username, nil
	}
	u, err := user.Lookup(username)
	if err != nil {
		return "", fmt.Errorf("查找本机账户 %q 失败: %w", username, err)
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return "", fmt.Errorf("解析 UID 失败 (%s): %w", u.Uid, err)
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return "", fmt.Errorf("解析 GID 失败 (%s): %w", u.Gid, err)
	}
	var groups []uint32
	if gids, gerr := u.GroupIds(); gerr == nil {
		for _, gs := range gids {
			if gv, perr := strconv.ParseUint(gs, 10, 32); perr == nil {
				groups = append(groups, uint32(gv))
			}
		}
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid:    uint32(uid),
			Gid:    uint32(gid),
			Groups: groups,
		},
	}
	env := make([]string, 0, len(os.Environ())+4)
	hasAuthSock := false
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "HOME=") || strings.HasPrefix(kv, "USER=") || strings.HasPrefix(kv, "LOGNAME=") {
			continue
		}
		if strings.HasPrefix(kv, "SSH_AUTH_SOCK=") && len(kv) > len("SSH_AUTH_SOCK=") {
			hasAuthSock = true
		}
		env = append(env, kv)
	}
	env = append(env, "HOME="+u.HomeDir, "USER="+u.Username, "LOGNAME="+u.Username)
	// macOS LaunchDaemon 以 root 运行时没有用户态 SSH_AUTH_SOCK，从控制台用户的 launchd 会话取回以支持 Keychain/ssh-agent 密钥。
	if !hasAuthSock && runtime.GOOS == "darwin" {
		if out, err := exec.Command("/bin/launchctl", "asuser", u.Uid, "/bin/launchctl", "getenv", "SSH_AUTH_SOCK").Output(); err == nil {
			if sock := strings.TrimSpace(string(out)); sock != "" {
				env = append(env, "SSH_AUTH_SOCK="+sock)
			}
		}
	}
	cmd.Env = env
	if u.HomeDir != "" {
		cmd.Dir = u.HomeDir
	}
	return u.Username, nil
}
