//go:build !windows

package mynet

import (
	"os"

	"strings"
	"syscall"
)

// gnbExeName 平台可执行名。
func gnbExeName() string { return "gnb" }

// gnbExtraDirs 非 Windows 的 gnb 常见安装位。
func gnbExtraDirs() []string {
	return []string{"/usr/bin", "/usr/local/bin", "/opt/mynet/bin"}
}

// pidAlive 存在性检查：signal 0 不发信号，只问「这个 pid 还在不在」。
func pidAlive(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Signal(syscall.Signal(0)) == nil
}

// osRouteExists 查系统路由表里有没有这个目的地。
func osRouteExists(dest string) bool {
	bin := lookPathAny("ip")
	if bin == "" {
		bin = lookPathAny("route")
	}
	if bin == "" {
		return false
	}
	var out []byte
	var err error
	if strings.HasSuffix(bin, "ip") {
		out, err = statusOutput(bin, "route", "show", dest)
	} else {
		out, err = statusOutput(bin, "-n", "get", dest)
	}
	if err != nil {
		return false
	}
	return len(out) > 0 && !strings.Contains(string(out), "not in table") && !strings.Contains(string(out), "No route")
}

// localRouteExists 判断目标是否已经由物理网卡承载（非隧道口）。
func localRouteExists(host string) bool {
	return darwinRouteGet(host) || osRouteExists(host)
}

func darwinRouteGet(host string) bool {
	bin := lookPathAny("route")
	if bin == "" {
		return false
	}
	out, err := statusOutput(bin, "-n", "get", host)
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "interface:")
}

func statusRouteProbes() (func(string) bool, func(string) bool) {
	return osRouteExists, localRouteExists
}

// dumpSystemRoutes 系统 IPv4 路由表摘录（UI「系统路由」标签）。
// darwin/netstat 或 linux/route；失败返回空串，前端显示「不可用」。
func dumpSystemRoutes() string {
	if bin := lookPathAny("netstat"); bin != "" {
		out, err := statusOutput(bin, "-rn", "-f", "inet")
		if err == nil {
			return clipText(string(out), 8000)
		}
	}
	if bin := lookPathAny("route"); bin != "" {
		out, err := statusOutput(bin, "-n", "get", "default")
		if err == nil {
			return clipText(string(out), 4000)
		}
	}
	return ""
}
