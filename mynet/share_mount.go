package mynet

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// macOS handles credentials in the interactive user's own session. Never put
// passwords in the URL, JavaScript, or a process argument.
const netFSMountScript = `
ObjC.import('NetFS')
function run(args) {
 const url = $.NSURL.URLWithString(args[0])
 const dir = $.NSURL.fileURLWithPathIsDirectory(args[1],true)
 const open = $.NSMutableDictionary.alloc.init
 open.setObjectForKey($('AllowUI'), $('UIOption'))
 const opts = $.NSMutableDictionary.alloc.init
 opts.setObjectForKey($.NSNumber.numberWithBool(true), $('MountAtMountDir'))
 opts.setObjectForKey($.NSNumber.numberWithInt(28), $('MountFlags'))
 const result = $.NetFSMountURLSync(url,dir,null,null,open,opts,null)
 return String(result)
}
`

type mountFailure struct{ code, guidance string }

func (e *mountFailure) Error() string { return e.guidance }

func describeMountFailure(err error) *mountFailure {
	var known *mountFailure
	if errors.As(err, &known) {
		return known
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return &mountFailure{"SHARE_MOUNT_TIMEOUT", "挂载超时，请检查对方共享服务并及时完成系统登录。"}
	case os.IsPermission(err):
		return &mountFailure{"SHARE_DIRECTORY_DENIED", "无法访问本机挂载目录，请检查系统文档目录权限。"}
	}
	return &mountFailure{"SHARE_MOUNT_FAILED", "系统未能挂载 SMB 共享，请确认共享名和系统 SMB 支持。"}
}

func checkSMBPort(ctx context.Context, vip string) error {
	conn, err := (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, "tcp4", net.JoinHostPort(vip, "445"))
	if err == nil {
		return conn.Close()
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return &mountFailure{"SHARE_PORT_REFUSED", vip + " 拒绝了 SMB 连接，请确认对方已开启共享。"}
	}
	return &mountFailure{"SHARE_PORT_UNREACHABLE", "无法连接 " + vip + ":445，请确认对方在线、已授权本机组网 IP，并检查防火墙。"}
}

func netFSResult(code string) error {
	switch strings.TrimSpace(code) {
	case "0":
		return nil
	case "-128", "89":
		return &mountFailure{"SHARE_LOGIN_CANCELLED", "已取消系统登录。"}
	case "13", "80", "81", "-5023", "-5000":
		return &mountFailure{"SHARE_AUTH_DENIED", "对方拒绝访问，请确认本机 IP 已获授权，并在系统登录框使用对方的共享账号。"}
	case "2", "-5018":
		return &mountFailure{"SHARE_NOT_FOUND", "对方未提供此共享目录，请确认共享名和共享状态。"}
	case "17", "16":
		return &mountFailure{"SHARE_MOUNT_BUSY", "该共享已在其他位置挂载或目录被占用，请先在访达中推出。"}
	case "60", "61", "65":
		return &mountFailure{"SHARE_CONNECTION_LOST", "SMB 连接中断，请检查对方设备的网络和共享服务。"}
	}
	n, err := strconv.Atoi(strings.TrimSpace(code))
	if err != nil {
		return errors.New("invalid NetFS response")
	}
	return &mountFailure{"SHARE_NETFS_FAILED", "macOS 挂载失败，系统错误码 " + strconv.Itoa(n) + "。"}
}

func macMount(ctx context.Context, u shareDesktopUser, vip, name, dir string) error {
	// The cloud's placeholder username "mynetshare" is not an OS account.
	args := []string{"/usr/bin/osascript", "-l", "JavaScript", "-e", netFSMountScript, "--", buildSMBURL(vip, name, "", ""), dir}
	if os.Geteuid() == 0 {
		if u.Username == "" || u.Username == "root" {
			return os.ErrPermission
		}
		uid, err := exec.CommandContext(ctx, "/usr/bin/id", "-u", u.Username).Output()
		if err != nil {
			return err
		}
		args = append([]string{"/bin/launchctl", "asuser", strings.TrimSpace(string(uid)), "/usr/bin/sudo", "-n", "-H", "-u", u.Username, "--"}, args...)
	}
	out, err := exec.CommandContext(ctx, args[0], args[1:]...).Output()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return &mountFailure{"SHARE_LOGIN_UNAVAILABLE", "无法打开 macOS 共享登录窗口，请确认已登录桌面并允许访问文档目录。"}
	}
	return netFSResult(string(out))
}
