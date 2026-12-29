package main

import (
	"net"
	"strings"
	"sync"
)

// egressIPCache 保存 HTTP 控制面的观测值。不能作为 GNB 打洞候选，
// 也不回填到下一次心跳。个人中转的 IPv4 覆盖配置优先于此缓存。
type egressIPCache struct {
	mu sync.RWMutex
	ip string
}

func (c *egressIPCache) Get() string {
	if c == nil {
		return ""
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.ip
}

// Update 更新缓存的出网 IP，返回 (是否发生变化, 旧值)。
func (c *egressIPCache) Update(newIP string) (bool, string) {
	if c == nil {
		return false, ""
	}
	clean := strings.TrimSpace(newIP)
	if clean == "" || net.ParseIP(clean) == nil {
		return false, ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ip == clean {
		return false, c.ip
	}
	old := c.ip
	c.ip = clean
	return true, old
}

// isIgnoredLocalInterface 判断接口是否属于隧道、容器或虚拟化桥接网卡。
// 这些虚拟接口的创建/销毁/闪断不代表宿主机物理出口变更，不应触发 gnb 服务重载。
func isIgnoredLocalInterface(iface net.Interface) bool {
	name := strings.ToLower(strings.TrimSpace(iface.Name))
	for _, prefix := range []string{
		"utun", "tun", "tap", "gnb", "wg",
		"docker", "br-", "veth", "virbr", "cni", "flannel", "podman",
		"bridge", "vmenet", "vmnet", "vboxnet",
		"awdl", "llw", "anpi",
	} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return isPlatformTunnel(iface)
}

// collectLocalNonLoopbackIPs 供 deviceinfo 与出口变更监测共用。
// 隧道及虚拟化/容器桥接接口的创建与销毁不能再次触发服务重载。
func collectLocalNonLoopbackIPs() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isIgnoredLocalInterface(iface) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
				continue
			}
			v4 := ip.To4()
			if v4 == nil {
				continue
			}
			s := v4.String()
			if _, ok := seen[s]; ok {
				continue
			}
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

// Called after the previous node's reporters have exited.
func (c *egressIPCache) reset() {
	c.mu.Lock()
	c.ip = ""
	c.mu.Unlock()
}
