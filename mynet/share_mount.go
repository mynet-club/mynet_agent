package mynet

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"regexp"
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

// netFSMountCredsScript reads {"username","password"} from stdin so secrets
// never appear in URLs, JavaScript source, argv, or environment variables.
const netFSMountCredsScript = `
ObjC.import('Foundation')
ObjC.import('NetFS')
function run(args) {
 const data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile
 const raw = ObjC.unwrap($.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding)) || '{}'
 const creds = JSON.parse(raw)
 const url = $.NSURL.URLWithString(args[0])
 const dir = $.NSURL.fileURLWithPathIsDirectory(args[1], true)
 const user = creds.username ? $(creds.username) : null
 const pass = creds.password ? $(creds.password) : null
 const open = $.NSMutableDictionary.alloc.init
 open.setObjectForKey($('NoUI'), $('UIOption'))
 const opts = $.NSMutableDictionary.alloc.init
 opts.setObjectForKey($.NSNumber.numberWithBool(true), $('MountAtMountDir'))
 opts.setObjectForKey($.NSNumber.numberWithInt(28), $('MountFlags'))
 const result = $.NetFSMountURLSync(url, dir, user, pass, open, opts, null)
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
		return &mountFailure{"SHARE_AUTH_DENIED", "对方拒绝访问，请确认本机 IP 已获授权，并使用对方的共享账号密码。"}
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

func macMount(ctx context.Context, u shareDesktopUser, vip, name, dir, login, pass string) error {
	// The cloud's placeholder username "mynetshare" is not an OS account.
	script := netFSMountScript
	useCreds := pass != ""
	if useCreds {
		script = netFSMountCredsScript
	}
	args := []string{"/usr/bin/osascript", "-l", "JavaScript", "-e", script, "--", buildSMBURL(vip, name, "", ""), dir}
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
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	if useCreds {
		raw, _ := json.Marshal(map[string]string{
			"username": login,
			"password": pass,
		})
		cmd.Stdin = strings.NewReader(string(raw))
	}
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		if useCreds {
			return &mountFailure{"SHARE_MOUNT_FAILED", "无法通过系统 NetFS 挂载共享，请确认已登录桌面并允许访问文档目录。"}
		}
		return &mountFailure{"SHARE_LOGIN_UNAVAILABLE", "无法打开 macOS 共享登录窗口，请确认已登录桌面并允许访问文档目录。"}
	}
	return netFSResult(string(out))
}

func macUnmount(ctx context.Context, u shareDesktopUser, dir string) error {
	runCmd := func(bin string, args ...string) ([]byte, error) {
		full := append([]string{bin}, args...)
		if os.Geteuid() == 0 && u.Username != "" && u.Username != "root" {
			full = append([]string{"/usr/bin/sudo", "-n", "-u", u.Username, "--"}, full...)
		}
		return exec.CommandContext(ctx, full[0], full[1:]...).CombinedOutput()
	}
	out, err := runCmd("/usr/sbin/diskutil", "unmount", dir)
	if err == nil {
		return nil
	}
	out2, err2 := exec.CommandContext(ctx, "/sbin/umount", dir).CombinedOutput()
	if err2 == nil {
		return nil
	}
	combined := strings.ToLower(string(out) + " " + string(out2))
	if strings.Contains(combined, "busy") || strings.Contains(combined, "in use") {
		return &mountFailure{"SHARE_UNMOUNT_BUSY", "共享目录正在被其他应用占用，请关闭相关文件或访达窗口后重试。"}
	}
	if strings.Contains(combined, "not currently mounted") || strings.Contains(combined, "not mounted") {
		return nil
	}
	return &mountFailure{"SHARE_UNMOUNT_FAILED", "无法推出共享目录，请在访达中手动推出。"}
}

var win32MarkerRe = regexp.MustCompile(`MYNET_WIN32:(\d+)`)
var win32SystemErrRe = regexp.MustCompile(`(?i)(?:system error|error code|win32|status)\s*[:=#]?\s*(\d+)`)

func parseWindowsMountError(output string, hadCreds bool) error {
	lower := strings.ToLower(output)
	if strings.Contains(output, "MYNET_ERR:UNAVAILABLE") {
		return &mountFailure{"SHARE_NOT_FOUND", "共享映射已建立但目录不可访问，请确认对方共享路径权限。"}
	}
	code := ""
	if m := win32MarkerRe.FindStringSubmatch(output); len(m) == 2 {
		code = m[1]
	} else if m := win32SystemErrRe.FindStringSubmatch(output); len(m) == 2 {
		code = m[1]
	}
	switch code {
	case "5", "86", "1326", "1311", "1909":
		if !hadCreds {
			return &mountFailure{"SHARE_AUTH_REQUIRED", "对方共享需要账号密码，请输入对方设备的登录凭据。"}
		}
		return &mountFailure{"SHARE_AUTH_DENIED", "凭据被拒绝或权限不足，请检查用户名和密码。"}
	case "53", "67":
		return &mountFailure{"SHARE_NOT_FOUND", "对方未提供此共享目录或网络路径不可达，请确认共享名。"}
	case "1219":
		return &mountFailure{"SHARE_SESSION_CONFLICT", "Windows 不允许同一设备使用不同凭据建立多个 SMB 连接，请先推出该设备的已有挂载后重试。"}
	case "59", "64", "1208", "1222", "1231":
		return &mountFailure{"SHARE_CONNECTION_LOST", "SMB 连接中断，请检查对方设备的网络和共享服务。"}
	}
	switch {
	case strings.Contains(lower, "multiple connections") || strings.Contains(lower, "1219"):
		return &mountFailure{"SHARE_SESSION_CONFLICT", "Windows 不允许同一设备使用不同凭据建立多个 SMB 连接，请先推出该设备的已有挂载后重试。"}
	case strings.Contains(lower, "access is denied") || strings.Contains(lower, "logon failure") || strings.Contains(lower, "incorrect password") || strings.Contains(lower, "bad password"):
		if !hadCreds {
			return &mountFailure{"SHARE_AUTH_REQUIRED", "对方共享需要账号密码，请输入对方设备的登录凭据。"}
		}
		return &mountFailure{"SHARE_AUTH_DENIED", "凭据被拒绝或权限不足，请检查用户名和密码。"}
	case strings.Contains(lower, "network name cannot be found") || strings.Contains(lower, "network path was not found"):
		return &mountFailure{"SHARE_NOT_FOUND", "对方未提供此共享目录或网络路径不可达，请确认共享名。"}
	}
	return &mountFailure{"SHARE_MOUNT_FAILED", "Windows 未能挂载 SMB 共享，请确认对方共享服务和本机权限。"}
}
