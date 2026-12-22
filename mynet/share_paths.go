package mynet

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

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

func mountPeerDirectory(u shareDesktopUser, vip, name, login, pass string) (string, error) {
	if !validPeer(vip) || name == "" || sanitizeShareName(name) != name || strings.ContainsAny(login, ",/\\\r\n") {
		return "", errors.New("无效的共享地址或用户")
	}
	root := filepath.Join(documentsDir(u), "MyNet")
	dir := filepath.Join(root, vip)
	if err := shareEnsureDirFn(root, u); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 48*time.Second)
	defer cancel()
	if runtime.GOOS == "windows" {
		// Map the SMB session first. Windows exposes a mapped UNC through a directory link.
		cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", `
 $ErrorActionPreference='Stop'
 $p=$env:MYNET_TARGET
 $unc=$env:MYNET_UNC
 $item=Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
 if ($item -and ($item.LinkType -ne 'SymbolicLink' -or $item.Target[0] -ne $unc)) {throw 'occupied'}
 if (!(Get-SmbMapping -RemotePath $unc -ErrorAction SilentlyContinue | Where-Object Status -eq 'OK')) {
   $opts=@{RemotePath=$unc;Persistent=$false}
   if ($env:MYNET_PASSWORD) {$opts.UserName=$env:MYNET_LOGIN; $opts.Password=$env:MYNET_PASSWORD}
   New-SmbMapping @opts | Out-Null
 }
 if (!(Test-Path -LiteralPath $unc -PathType Container)) {throw 'unavailable'}
 if (!$item) {New-Item -ItemType SymbolicLink -Path $p -Target $unc | Out-Null}
 if (!(Test-Path -LiteralPath $p -PathType Container)) {throw 'mount failed'}`)
		done, err := prepareDesktopCommand(cmd)
		if err != nil {
			return "", err
		}
		defer done()
		if cmd.Env == nil {
			cmd.Env = os.Environ()
		}
		cmd.Env = append(cmd.Env, "MYNET_TARGET="+dir, "MYNET_UNC="+`\\`+vip+`\`+name, "MYNET_LOGIN="+login, "MYNET_PASSWORD="+pass)
		return dir, cmd.Run()
	}
	status := func() (bool, bool, error) {
		out, err := exec.CommandContext(ctx, "mount").Output()
		matched, occupied := mountStatus(string(out), dir, vip, name)
		return matched, occupied, err
	}
	if matched, occupied, err := status(); err != nil {
		return "", err
	} else if matched {
		return dir, nil
	} else if occupied {
		return "", &mountFailure{"SHARE_MOUNT_BUSY", "该 IP 的目录已有其他挂载，请先推出。"}
	}
	if err := shareEnsureDirFn(dir, u); err != nil {
		return "", err
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		return "", &mountFailure{"SHARE_DIRECTORY_BUSY", "本机 MyNet/" + vip + " 非空或不可访问，请先移走本地文件。"}
	}
	if err := checkSMBPort(ctx, vip); err != nil {
		return "", err
	}
	if runtime.GOOS == "darwin" {
		if err := macMount(ctx, u, vip, name, dir); err != nil {
			return "", err
		}
	} else {
		opts := "nosuid,nodev,noexec,guest"
		if login != "" {
			opts = "nosuid,nodev,noexec,username=" + login
		}
		cmd := exec.CommandContext(ctx, "mount", "-t", "cifs", "//"+vip+"/"+name, dir, "-o", opts)
		cmd.Env = append(os.Environ(), "PASSWD="+pass)
		if out, err := cmd.CombinedOutput(); err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if strings.Contains(strings.ToLower(string(out)), "permission denied") {
				return "", netFSResult("13")
			}
			return "", err
		}
	}
	if matched, _, err := status(); err != nil || !matched {
		return "", &mountFailure{"SHARE_MOUNT_UNVERIFIED", "系统未在 MyNet/" + vip + " 确认目标共享，请检查已有挂载。"}
	}
	return dir, nil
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
