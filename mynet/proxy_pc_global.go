package mynet

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/driver"
	"github.com/mynet-club/mynet_agent/mynet/driver/gnbmap"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// Split only branches containing an exception. No default route is replaced,
// and the number of operations depends on exceptions, not the address space.
func pcGlobalPrefixes(exceptions []string) ([]string, error) {
	skip := map[netip.Prefix]bool{}
	split := map[netip.Prefix]bool{}
	add := func(raw string) error {
		p, err := netip.ParsePrefix(normalizeCIDR(raw))
		if err != nil || !p.Addr().Is4() || p.Bits() == 0 {
			return fmt.Errorf("无效的全局模式直连地址 %q", raw)
		}
		p = p.Masked()
		skip[p] = true
		for n := p.Bits() - 1; n >= 0; n-- {
			parent := netip.PrefixFrom(p.Addr(), n).Masked()
			if split[parent] {
				break
			}
			split[parent] = true
		}
		return nil
	}
	for _, raw := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3"} {
		if err := add(raw); err != nil {
			return nil, err
		}
	}
	for _, raw := range exceptions {
		if err := add(raw); err != nil {
			return nil, err
		}
	}
	var result []string
	var visit func(netip.Prefix)
	visit = func(p netip.Prefix) {
		if skip[p] {
			return
		}
		if !split[p] {
			result = append(result, p.String())
			return
		}
		n := p.Bits()
		a := p.Addr().As4()
		visit(netip.PrefixFrom(p.Addr(), n+1))
		a[n/8] |= 128 >> uint(n%8)
		visit(netip.PrefixFrom(netip.AddrFrom4(a), n+1))
	}
	visit(netip.MustParsePrefix("0.0.0.0/0"))
	return result, nil
}

func pcTransportIPs(dump string) []string {
	seen := map[string]bool{}
	var ips []string
	for _, line := range strings.Split(dump, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || (f[0] != "wan_ipv4" && f[0] != "address") {
			continue
		}
		for _, v := range f[1:] {
			if host, _, err := net.SplitHostPort(v); err == nil {
				v = host
			}
			if a, err := netip.ParseAddr(v); err == nil && a.Is4() && !a.IsUnspecified() && !seen[v] {
				seen[v] = true
				ips = append(ips, v)
			}
		}
	}
	return ips
}

func livePCGlobalPrefixes() ([]string, error) {
	if !isPCDNSPlatform() {
		return nil, fmt.Errorf("全局模式只用于 PC")
	}
	if id, _ := currentExitProbe(); id == "" {
		return nil, fmt.Errorf("全局模式需要选择加速设备")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var except []string
	if env, err := loadBundleEnvelope(); err == nil && env.WireGuard != nil && env.Gnb == nil {
		dev := liveHookTunDevice()
		if dev == "" {
			return nil, fmt.Errorf("WireGuard 隧道未启动")
		}
		if iface, err := hookInterface(dev); err == nil {
			dev = iface.Name
		}
		except, err = pcWireGuardEndpoints(ctx, dev)
		if err != nil {
			return nil, err
		}
	} else {
		except, err = pcGNBTransportIPs(ctx)
		if err != nil {
			return nil, err
		}
		if env != nil && env.Gnb != nil && env.Gnb.Discovery != nil {
			d := env.Gnb.Discovery
			for _, v := range d.IndexServers {
				except = append(except, pcTransportIPs("address "+v)...)
			}
			if d.Ordinary != nil {
				for _, v := range d.Ordinary.Servers {
					except = append(except, pcTransportIPs("address "+v)...)
				}
			}
			for _, v := range d.StaticNodes {
				except = append(except, pcTransportIPs("address "+v.Endpoint)...)
			}
		}
	}
	if len(except) == 0 {
		return nil, fmt.Errorf("缺少可排除的传输地址")
	}
	locals := localConnectedNets()
	if len(locals) == 0 {
		return nil, fmt.Errorf("无法确认本机 IPv4 直连网段")
	}
	for _, subnet := range locals {
		except = append(except, subnet.String())
	}
	except = append(except, loadHookDirectIPs()...)
	prefixes, err := pcGlobalPrefixes(except)
	if err != nil {
		return nil, err
	}
	if len(prefixes) == 0 || len(prefixes) > pcPinMaxIPs {
		return nil, fmt.Errorf("全局模式生成 %d 条路由，超出 PC 会话范围 1–%d", len(prefixes), pcPinMaxIPs)
	}
	return prefixes, nil
}

// Reuse the PC session supervisor and its crash recovery, without binding a
// DNS socket or changing system resolvers when the user wants routing alone.
func pcRoutesOnly() bool {
	st, err := LoadProxyState()
	return err == nil && st != nil && st.Desktop != nil && st.Desktop.Enabled && st.Desktop.GlobalMode && !st.Desktop.DNSEnabled
}

func pcRoutesReady(pid int) bool {
	data, err := os.ReadFile(dnsHookPIDFile() + ".routes")
	return err == nil && pid > 0 && string(data) == strconv.Itoa(pid)
}

func runPCGlobalWorker(done <-chan struct{}) error {
	pins := newPCProxySession()
	if err := pins.load(hookTunDevice()); err != nil {
		return err
	}
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	marker := dnsHookPIDFile() + ".routes"
	defer os.Remove(marker)
	first := true
	for {
		dev := liveHookTunDevice()
		if dev == "" || !pcRoutesOnly() {
			return nil
		}
		prefixes, err := livePCGlobalPrefixes()
		if err != nil {
			return err
		}
		if err := pins.sync(&dnsHookRules{globalPrefixes: prefixes}, dev, time.Now()); err != nil {
			return err
		}
		if first {
			if err := os.WriteFile(marker, []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
				return err
			}
			first = false
		}
		select {
		case <-done:
			return nil
		case <-ticker.C:
		}
	}
}

// Use the same public peer projection as the status page. Retain the
// original deadline and CLI fallback for unsupported userspace devices.
func pcWireGuardEndpoints(ctx context.Context, dev string) ([]string, error) {
	done := make(chan []string, 1)
	go func() {
		peers, err := driver.NewWireGuardDriver(dev, 0).GetAllPeers()
		var endpoints []string
		if err == nil {
			for _, p := range peers {
				endpoints = append(endpoints, pcTransportIPs("address "+p.Endpoint)...)
			}
		}
		done <- endpoints
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case ips := <-done:
		if len(ips) > 0 {
			return ips, nil
		}
	}
	out, err := exec.CommandContext(ctx, resolveBin("wg"), "show", dev, "endpoints").Output()
	if err != nil {
		return nil, fmt.Errorf("无法确认 WireGuard 传输地址")
	}
	var ips []string
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			ips = append(ips, pcTransportIPs("address "+f[1])...)
		}
	}
	return ips, nil
}

func pcGNBTransportIPs(ctx context.Context) ([]string, error) {
	path, err := utils.ResolveGNBMapPath()
	if err != nil {
		return nil, fmt.Errorf("无法确认运行中的隧道地址: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ips, err := gnbmap.ReadTransportIPv4(path)
	if err != nil {
		return nil, fmt.Errorf("无法读取隧道传输地址: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	result := make([]string, 0, len(ips))
	for _, ip := range ips {
		result = append(result, ip.String())
	}
	return result, nil
}
