//go:build linux

package creds

import (
	"net"
	"os"
	"sort"
	"strings"
)

// readHardwareID 依次读取 Linux / OpenWrt 稳定硬件标识：
//  1. /etc/machine-id
//  2. /var/lib/dbus/machine-id
//  3. /sys/class/dmi/id/product_uuid（x86 服务器/软路由）
//  4. /proc/device-tree/serial-number（ARM 路由器/开发板）
//  5. 固定物理网卡 MAC（OpenWrt 无 machine-id 时的确定性兜底）
func readHardwareID() string {
	for _, p := range []string{
		"/etc/machine-id",
		"/var/lib/dbus/machine-id",
		"/sys/class/dmi/id/product_uuid",
		"/proc/device-tree/serial-number",
	} {
		if b, err := os.ReadFile(p); err == nil {
			s := strings.TrimSpace(strings.Trim(string(b), "\x00"))
			if s != "" && !isPlaceholderHardwareID(s) {
				return s
			}
		}
	}
	return readStablePrimaryMAC()
}

func isPlaceholderHardwareID(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	return low == "" ||
		low == "00000000-0000-0000-0000-000000000000" ||
		low == "ffffffff-ffff-ffff-ffff-ffffffffffff" ||
		low == "not specified" ||
		low == "to be filled by o.e.m."
}

func readStablePrimaryMAC() string {
	// OpenWrt 优先 br-lan / eth0，其次字典序首个非回环非虚拟网卡
	for _, preferred := range []string{"br-lan", "eth0", "enp1s0", "ens3"} {
		if iface, err := net.InterfaceByName(preferred); err == nil && len(iface.HardwareAddr) >= 6 {
			mac := strings.ToLower(iface.HardwareAddr.String())
			if mac != "" && mac != "00:00:00:00:00:00" {
				return "mac:" + mac
			}
		}
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	sort.Slice(ifaces, func(i, j int) bool { return ifaces[i].Name < ifaces[j].Name })
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || len(iface.HardwareAddr) < 6 {
			continue
		}
		name := strings.ToLower(iface.Name)
		if strings.HasPrefix(name, "gnb") || strings.HasPrefix(name, "wg") ||
			strings.HasPrefix(name, "tun") || strings.HasPrefix(name, "tap") ||
			strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "veth") {
			continue
		}
		mac := strings.ToLower(iface.HardwareAddr.String())
		if mac != "" && mac != "00:00:00:00:00:00" {
			return "mac:" + mac
		}
	}
	return ""
}
