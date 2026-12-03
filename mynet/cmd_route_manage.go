package mynet

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// cmdRouteAdd / cmdRouteDel —— 本机系统路由增删（供 WebUI 系统路由页调用）。
//
// 安全边界：
//   - 仅接受合法 IPv4/CIDR；
//   - 增删操作均硬拒绝默认路由（default / 0.0.0.0/0）、回环（127.0.0.0/8）、
//     链路本地（169.254.0.0/16）、组播（224.0.0.0/4）与广播（255.255.255.255），
//     防止界面误改导致本机断网或无法访问 127.0.0.1:8096。
func cmdRouteAdd(args []string) int {
	dest, via, dev, err := parseRouteManageArgs(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 2
	}
	if isProtectedSystemRoute(dest) {
		fmt.Fprintf(os.Stderr, "拒绝添加受保护的系统路由: %s\n", dest)
		return 2
	}
	if via == "" && dev == "" {
		fmt.Fprintln(os.Stderr, "必须指定 --via <网关IP> 或 --dev <网卡名>")
		return 2
	}
	if err := osRouteAdd(dest, via, dev); err != nil {
		fmt.Fprintf(os.Stderr, "添加路由失败: %v\n", err)
		return 1
	}
	fmt.Printf("已添加路由 %s (via=%s dev=%s)\n", dest, orDash(via), orDash(dev))
	return 0
}

func cmdRouteDel(args []string) int {
	dest, via, dev, err := parseRouteManageArgs(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 2
	}
	if isProtectedSystemRoute(dest) {
		fmt.Fprintf(os.Stderr, "拒绝删除受保护的系统路由: %s\n", dest)
		return 2
	}
	if err := osRouteDel(dest, via, dev); err != nil {
		fmt.Fprintf(os.Stderr, "删除路由失败: %v\n", err)
		return 1
	}
	fmt.Printf("已删除路由 %s\n", dest)
	return 0
}

func parseRouteManageArgs(args []string) (dest, via, dev string, err error) {
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--dest":
			if i+1 < len(args) {
				dest = strings.TrimSpace(args[i+1])
				i++
			}
		case "--via":
			if i+1 < len(args) {
				via = strings.TrimSpace(args[i+1])
				i++
			}
		case "--dev":
			if i+1 < len(args) {
				dev = strings.TrimSpace(args[i+1])
				i++
			}
		}
	}
	if dest == "" {
		return "", "", "", fmt.Errorf("缺少 --dest <CIDR|IP>")
	}
	normDest, err := normalizeIPv4Dest(dest)
	if err != nil {
		return "", "", "", fmt.Errorf("非法目标地址 %q: %w", dest, err)
	}
	if via != "" {
		ip := net.ParseIP(via)
		if ip == nil || ip.To4() == nil {
			return "", "", "", fmt.Errorf("非法网关 IP: %q", via)
		}
		via = ip.To4().String()
	}
	if dev != "" {
		for _, ch := range dev {
			ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
				(ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.'
			if !ok {
				return "", "", "", fmt.Errorf("非法网卡名: %q", dev)
			}
		}
	}
	return normDest, via, dev, nil
}

// normalizeIPv4Dest 支持完整 IPv4/CIDR、裸 IPv4 以及 BSD netstat 简写（如 10.182.236/24 或 192.168.0/24）。
func normalizeIPv4Dest(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.EqualFold(s, "default") {
		return "", fmt.Errorf("不允许 default 目标")
	}
	if strings.Contains(s, "/") {
		parts := strings.SplitN(s, "/", 2)
		ipPart := expandBSDIPv4(parts[0])
		_, ipnet, err := net.ParseCIDR(ipPart + "/" + parts[1])
		if err != nil || ipnet.IP.To4() == nil {
			return "", fmt.Errorf("无效 IPv4 CIDR")
		}
		return ipnet.String(), nil
	}
	ip := net.ParseIP(expandBSDIPv4(s))
	if ip == nil || ip.To4() == nil {
		return "", fmt.Errorf("无效 IPv4 地址")
	}
	return ip.To4().String() + "/32", nil
}

func expandBSDIPv4(s string) string {
	dots := strings.Count(s, ".")
	if dots == 0 && len(s) > 0 {
		return s + ".0.0.0"
	}
	if dots == 1 {
		return s + ".0.0"
	}
	if dots == 2 {
		return s + ".0"
	}
	return s
}

func isProtectedSystemRoute(cidr string) bool {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil || ipnet.IP.To4() == nil {
		return true
	}
	ones, _ := ipnet.Mask.Size()
	ip4 := ipnet.IP.To4()
	if ones == 0 {
		return true // 0.0.0.0/0 默认路由
	}
	if ip4[0] == 127 {
		return true // 回环
	}
	if ip4[0] == 169 && ip4[1] == 254 {
		return true // 链路本地
	}
	if ip4[0] >= 224 {
		return true // 组播 / 保留 / 广播
	}
	return false
}

func osRouteAdd(dest, via, dev string) error {
	switch runtime.GOOS {
	case "linux":
		bin := lookPathAny("ip")
		if bin == "" {
			return fmt.Errorf("未找到 ip 命令")
		}
		args := []string{"route", "replace", dest}
		if via != "" {
			args = append(args, "via", via)
		}
		if dev != "" {
			args = append(args, "dev", dev)
		}
		out, err := exec.Command(bin, args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s", strings.TrimSpace(string(out)))
		}
		return nil

	case "darwin", "freebsd":
		bin := lookPathAny("route")
		if bin == "" {
			return fmt.Errorf("未找到 route 命令")
		}
		args := []string{"-n", "add"}
		if strings.HasSuffix(dest, "/32") {
			args = append(args, "-host", strings.TrimSuffix(dest, "/32"))
		} else {
			args = append(args, "-net", dest)
		}
		if via != "" {
			args = append(args, via)
		} else {
			args = append(args, "-interface", dev)
		}
		out, err := exec.Command(bin, args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s", strings.TrimSpace(string(out)))
		}
		return nil

	case "windows":
		_, ipnet, err := net.ParseCIDR(dest)
		if err != nil {
			return err
		}
		mask := net.IP(ipnet.Mask).String()
		gw := via
		if gw == "" {
			gw = "0.0.0.0"
		}
		args := []string{"add", ipnet.IP.String(), "mask", mask, gw}
		out, err := exec.Command("route", args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s", strings.TrimSpace(string(out)))
		}
		return nil

	default:
		return fmt.Errorf("当前平台不支持添加路由: %s", runtime.GOOS)
	}
}

func osRouteDel(dest, via, dev string) error {
	switch runtime.GOOS {
	case "linux":
		bin := lookPathAny("ip")
		if bin == "" {
			return fmt.Errorf("未找到 ip 命令")
		}
		args := []string{"route", "del", dest}
		if via != "" {
			args = append(args, "via", via)
		}
		if dev != "" {
			args = append(args, "dev", dev)
		}
		out, err := exec.Command(bin, args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s", strings.TrimSpace(string(out)))
		}
		return nil

	case "darwin", "freebsd":
		bin := lookPathAny("route")
		if bin == "" {
			return fmt.Errorf("未找到 route 命令")
		}
		args := []string{"-n", "delete"}
		if strings.HasSuffix(dest, "/32") {
			args = append(args, "-host", strings.TrimSuffix(dest, "/32"))
		} else {
			args = append(args, "-net", dest)
		}
		if via != "" {
			args = append(args, via)
		} else if dev != "" {
			args = append(args, "-interface", dev)
		}
		out, err := exec.Command(bin, args...).CombinedOutput()
		if err != nil {
			// 带 via/dev 失败时退回仅按目标删一次
			fallback := []string{"-n", "delete"}
			if strings.HasSuffix(dest, "/32") {
				fallback = append(fallback, "-host", strings.TrimSuffix(dest, "/32"))
			} else {
				fallback = append(fallback, "-net", dest)
			}
			out2, err2 := exec.Command(bin, fallback...).CombinedOutput()
			if err2 != nil {
				return fmt.Errorf("%s (%s)", strings.TrimSpace(string(out2)), strings.TrimSpace(string(out)))
			}
		}
		return nil

	case "windows":
		_, ipnet, err := net.ParseCIDR(dest)
		if err != nil {
			return err
		}
		mask := net.IP(ipnet.Mask).String()
		args := []string{"delete", ipnet.IP.String(), "mask", mask}
		out, err := exec.Command("route", args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s", strings.TrimSpace(string(out)))
		}
		return nil

	default:
		return fmt.Errorf("当前平台不支持删除路由: %s", runtime.GOOS)
	}
}
