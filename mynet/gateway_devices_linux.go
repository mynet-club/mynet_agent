//go:build linux && !android

package mynet

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

type gatewayLANPrefixes map[string][]netip.Prefix

// ip is invoked with fixed arguments. Bound the read so a pathological
// neighbour table cannot exhaust a small router's memory.
func gatewayIPRead(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var kind uint16
	var af byte
	switch strings.Join(args, " ") {
	case "-4 route show default":
		kind, af = syscall.RTM_GETROUTE, syscall.AF_INET
	case "-6 route show default":
		kind, af = syscall.RTM_GETROUTE, syscall.AF_INET6
	case "-4 neigh show":
		kind, af = syscall.RTM_GETNEIGH, syscall.AF_INET
	}
	if kind != 0 {
		if raw, err := gatewayNetlink(ctx, kind, af); err == nil {
			return raw, nil
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
	}
	cmd := exec.CommandContext(ctx, resolveBin("ip"), args...)
	r, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err = cmd.Start(); err != nil {
		return "", err
	}
	const limit = 2 << 20
	b, readErr := io.ReadAll(io.LimitReader(r, limit+1))
	if readErr != nil || len(b) > limit {
		cancel()
	}
	err = cmd.Wait()
	if readErr != nil {
		return "", readErr
	}
	if len(b) > limit {
		return "", fmt.Errorf("网络观测记录超过上限")
	}
	if err != nil {
		return "", fmt.Errorf("读取网络状态失败: %w", err)
	}
	return string(b), nil
}

func gatewayLANName(name string, physical bool) bool {
	n := strings.ToLower(name)
	for _, prefix := range []string{"lo", "wan", "ppp", "wwan", "tun", "tap", "wg", "gnb", "utun", "docker", "veth", "virbr", "br-docker", "podman", "cni", "flannel", "tailscale", "zt", "mynet", "kube", "vxlan", "ipsec", "gre", "sit", "ifb", "lxc"} {
		if strings.HasPrefix(n, prefix) {
			return false
		}
	}
	if strings.Contains(n, "wan") {
		return false
	}
	if physical {
		return true
	}
	// Avoid silently including arbitrary container bridges (br-<hash>).
	for _, prefix := range []string{"lan", "br-lan", "br0", "br1", "br-office", "br-home", "br-guest", "eth", "enp", "ens", "eno", "enx", "bond", "vlan", "wlan", "sglan"} {
		if strings.HasPrefix(n, prefix) {
			return true
		}
	}
	return false
}

// A single-arm router may have its default route on the LAN bridge.
// Trust only an explicit netifd LAN role with no competing WAN assignment.
func gatewayNetifdLAN(raw []byte) string {
	var dump struct {
		Interfaces []struct {
			Name   string `json:"interface"`
			Device string `json:"l3_device"`
			Link   string `json:"device"`
			Up     bool   `json:"up"`
		} `json:"interface"`
	}
	if json.Unmarshal(raw, &dump) != nil {
		return ""
	}
	lan := ""
	for _, i := range dump.Interfaces {
		if i.Name == "lan" && i.Up {
			lan = i.Device
			if lan == "" {
				lan = i.Link
			}
		}
	}
	if lan == "" {
		return ""
	}
	for _, i := range dump.Interfaces {
		if strings.Contains(strings.ToLower(i.Name), "wan") && (i.Device == lan || i.Link == lan) {
			return ""
		}
	}
	return lan
}
func gatewaySideRouterLAN(ctx context.Context) string {
	if !isOpenWrt() {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(ctx, resolveBin("ubus"), "call", "network.interface", "dump").Output()
	if err != nil {
		return ""
	}
	return gatewayNetifdLAN(raw)
}

func gatewayLocalPrefixes(ctx context.Context) (gatewayLANPrefixes, error) {
	wan := map[string]bool{}
	for _, family := range []string{"-4", "-6"} {
		out, err := gatewayIPRead(ctx, family, "route", "show", "default")
		if err != nil {
			if family == "-6" && errors.Is(gatewayIPv6Status(), os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		f := strings.Fields(out)
		for i := 1; i < len(f); i++ {
			if f[i-1] == "dev" {
				wan[f[i]] = true
			}
		}
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	sideLAN := gatewaySideRouterLAN(ctx)
	lans := gatewayLANPrefixes{}
	for _, dev := range ifs {
		if (wan[dev.Name] && dev.Name != sideLAN) || dev.Flags&net.FlagUp == 0 || dev.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 || dev.Flags&net.FlagBroadcast == 0 || len(dev.HardwareAddr) != 6 {
			continue
		}
		_, physicalErr := os.Stat("/sys/class/net/" + dev.Name + "/device")
		if dev.Name != sideLAN && !gatewayLANName(dev.Name, physicalErr == nil) {
			continue
		}
		addrs, err := dev.Addrs()
		if err != nil {
			return nil, err
		}
		for _, a := range addrs {
			p, e := netip.ParsePrefix(a.String())
			if e == nil && p.Addr().Is4() && p.Addr().IsPrivate() && p.Bits() >= 8 && p.Bits() <= 30 {
				lans[dev.Name] = append(lans[dev.Name], p)
			}
		}
	}
	return lans, nil
}

func gatewayIPv6Status() error {
	_, err := os.Stat("/proc/net/if_inet6")
	return err
}

// GatewayLANs lists candidates only. Callers still have to authorize an
// ingress before attaching forwarding or DNS rules.
func GatewayLANs(ctx context.Context) ([]string, error) {
	lans, err := gatewayLocalPrefixes(ctx)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(lans))
	for name := range lans {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

func gatewayContains(prefixes []netip.Prefix, ip netip.Addr) bool {
	for _, p := range prefixes {
		if p.Addr() == ip {
			return false
		}
	}
	for _, p := range prefixes {
		if !p.Contains(ip) || p.Masked().Addr() == ip {
			continue
		}
		b := ip.As4()
		a := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
		mask := ^uint32(0) >> p.Bits()
		if a&mask != mask {
			return true
		}
	}
	return false
}

func gatewayNeighbors(lines string, lans gatewayLANPrefixes) []domain.GatewayObservation {
	var obs []domain.GatewayObservation
	for _, line := range strings.Split(lines, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 {
			continue
		}
		addr, err := netip.ParseAddr(f[0])
		if err != nil || !addr.Is4() {
			continue
		}
		var dev, mac, st string
		for i := 1; i < len(f); i++ {
			switch f[i] {
			case "dev", "lladdr":
				if i+1 < len(f) {
					if f[i] == "dev" {
						dev = f[i+1]
					} else {
						mac = f[i+1]
					}
					i++
				}
			case "REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT":
				st = f[i]
			}
		}
		if mac != "" && st != "" && gatewayContains(lans[dev], addr) {
			obs = append(obs, domain.GatewayObservation{LAN: dev, IP: addr.String(), MAC: mac, Neighbor: st})
		}
	}
	return obs
}

// dnsmasq's IPv4 lease format carries no interface. Only use it when
// exactly one local subnet can own the address, even if fewer LANs were
// selected by the user.
func gatewayLeases(r io.Reader, lans gatewayLANPrefixes, now int64) ([]domain.GatewayObservation, error) {
	sc := bufio.NewScanner(r)
	var obs []domain.GatewayObservation
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 {
			continue
		}
		exp, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil || exp < 0 || exp != 0 && exp <= now {
			continue
		}
		if exp == 0 {
			exp = 1<<63 - 1
		}
		addr, err := netip.ParseAddr(f[2])
		if err != nil || !addr.Is4() {
			continue
		}
		owner := ""
		for lan, p := range lans {
			if gatewayContains(p, addr) {
				if owner != "" {
					owner = ""
					break
				}
				owner = lan
			}
		}
		if owner != "" {
			obs = append(obs, domain.GatewayObservation{LAN: owner, IP: addr.String(), MAC: f[1], Hostname: f[3], LeaseUntil: exp})
		}
		if len(obs) > 16384 {
			return nil, fmt.Errorf("DHCP 租约数量超过上限")
		}
	}
	return obs, sc.Err()
}

func readGatewayLeaseFile(path string, lans gatewayLANPrefixes, now int64) ([]domain.GatewayObservation, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	const limit = 2 << 20
	if stat, ok := st.Sys().(*syscall.Stat_t); !ok || stat.Uid != 0 {
		// In particular /tmp/dhcp.leases must not be creatable by an
		// arbitrary local account and then trusted for route authorization.
		account, err := user.Lookup("dnsmasq")
		if !ok || err != nil || account.Uid != strconv.FormatUint(uint64(stat.Uid), 10) {
			return nil, fmt.Errorf("DHCP 租约文件属主不可信")
		}
	}
	if !st.Mode().IsRegular() || st.Size() > limit || st.Mode().Perm()&0002 != 0 {
		return nil, fmt.Errorf("DHCP 租约文件类型、权限或大小异常")
	}
	reader := &io.LimitedReader{R: f, N: limit + 1}
	obs, err := gatewayLeases(reader, lans, now)
	if reader.N == 0 {
		return nil, fmt.Errorf("DHCP 租约文件超过上限")
	}
	return obs, err
}

func gatewayUCIUnquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"')) {
		return s[1 : len(s)-1]
	}
	return s
}

func gatewayUCIValue(rest string) string {
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return ""
	}
	if rest[0] == '\'' || rest[0] == '"' {
		q := rest[0]
		if end := strings.IndexByte(rest[1:], q); end >= 0 {
			return rest[1 : 1+end]
		}
		return ""
	}
	if idx := strings.IndexByte(rest, '#'); idx >= 0 {
		rest = rest[:idx]
	}
	return strings.TrimSpace(rest)
}

// gatewayUCIStaticHosts parses OpenWrt /etc/config/dhcp `config host` static
// leases. Like dnsmasq leases, entries carry no interface and are only used
// when a single local LAN subnet unambiguously owns the IPv4 address.
func gatewayUCIStaticHosts(r io.Reader, lans gatewayLANPrefixes) ([]domain.GatewayObservation, error) {
	sc := bufio.NewScanner(r)
	var obs []domain.GatewayObservation
	var inHost, disabled bool
	var name, ipStr string
	var macs []string
	flush := func() error {
		defer func() {
			name, ipStr, macs, disabled = "", "", nil, false
		}()
		if !inHost || disabled || ipStr == "" || len(macs) == 0 {
			return nil
		}
		addr, err := netip.ParseAddr(ipStr)
		if err != nil || !addr.Is4() {
			return nil
		}
		owner := ""
		for lan, p := range lans {
			if gatewayContains(p, addr) {
				if owner != "" {
					owner = ""
					break
				}
				owner = lan
			}
		}
		if owner == "" {
			return nil
		}
		for _, mac := range macs {
			obs = append(obs, domain.GatewayObservation{
				LAN:        owner,
				IP:         addr.String(),
				MAC:        mac,
				Hostname:   name,
				LeaseUntil: 1<<63 - 1,
			})
			if len(obs) > 16384 {
				return fmt.Errorf("DHCP 静态绑定数量超过上限")
			}
		}
		return nil
	}
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "config":
			if err := flush(); err != nil {
				return nil, err
			}
			inHost = gatewayUCIUnquote(f[1]) == "host"
		case "option", "list":
			if !inHost || len(f) < 3 {
				continue
			}
			key := gatewayUCIUnquote(f[1])
			afterKeyword := strings.TrimSpace(strings.TrimPrefix(line, f[0]))
			afterKey := strings.TrimSpace(strings.TrimPrefix(afterKeyword, f[1]))
			val := gatewayUCIValue(afterKey)
			switch key {
			case "disabled":
				switch strings.ToLower(val) {
				case "0", "false", "off", "no":
				default:
					disabled = true
				}
			case "name":
				name = val
			case "ip":
				ipStr = val
			case "mac":
				for _, m := range strings.Fields(val) {
					macs = append(macs, m)
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return obs, nil
}

func readGatewayUCIHosts(path string, lans gatewayLANPrefixes) ([]domain.GatewayObservation, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	const limit = 2 << 20
	if stat, ok := st.Sys().(*syscall.Stat_t); !ok || stat.Uid != 0 {
		return nil, fmt.Errorf("DHCP 静态配置文件属主不可信")
	}
	if !st.Mode().IsRegular() || st.Size() > limit || st.Mode().Perm()&0002 != 0 {
		return nil, fmt.Errorf("DHCP 静态配置文件类型、权限或大小异常")
	}
	reader := &io.LimitedReader{R: f, N: limit + 1}
	obs, err := gatewayUCIStaticHosts(reader, lans)
	if reader.N == 0 {
		return nil, fmt.Errorf("DHCP 静态配置文件超过上限")
	}
	return obs, err
}

func DiscoverGatewayDevices(ctx context.Context, scope string, lans []string) ([]domain.GatewayDevice, error) {
	if scope == "" {
		return nil, fmt.Errorf("缺少网关身份作用域")
	}
	all, err := gatewayLocalPrefixes(ctx)
	if err != nil {
		return nil, err
	}
	selected := gatewayLANPrefixes{}
	if len(lans) == 0 {
		selected = all
	}
	for _, lan := range lans {
		if len(all[lan]) == 0 || selected[lan] != nil {
			return nil, fmt.Errorf("不可用或重复的 LAN 入口 %q", lan)
		}
		selected[lan] = all[lan]
	}
	if len(selected) == 0 {
		return []domain.GatewayDevice{}, nil
	}
	now := time.Now().Unix()
	raw, err := gatewayIPRead(ctx, "-4", "neigh", "show")
	if err != nil {
		return nil, err
	}
	obs := gatewayNeighbors(raw, selected)
	for _, path := range []string{"/tmp/dhcp.leases", "/var/lib/misc/dnsmasq.leases", "/var/lib/dnsmasq/dnsmasq.leases", "/run/dnsmasq/dnsmasq.leases"} {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		leases, err := readGatewayLeaseFile(path, all, now)
		if err != nil {
			return nil, err
		}
		for _, l := range leases {
			if selected[l.LAN] != nil {
				obs = append(obs, l)
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if hosts, err := readGatewayUCIHosts("/etc/config/dhcp", all); err != nil {
		return nil, err
	} else {
		for _, h := range hosts {
			if selected[h.LAN] != nil {
				obs = append(obs, h)
			}
		}
	}
	return gatewayUniqueSources(scope, now, obs)
}

// DNS and the single TUN both key sources by IPv4 alone. Preserve the
// LAN-specific device IDs for display but never authorize overlapping IPs.
func gatewayUniqueSources(scope string, now int64, obs []domain.GatewayObservation) ([]domain.GatewayDevice, error) {
	devices, err := domain.BuildGatewayDevices(scope, now, obs)
	if err != nil {
		return nil, err
	}
	owners := map[string]*domain.GatewayDevice{}
	for i := range devices {
		d := &devices[i]
		for _, ip := range d.Addresses {
			if prev := owners[ip]; prev != nil && prev.LANID != d.LANID {
				prev.Verified, prev.Conflict, prev.Evidence = false, true, "conflict"
				d.Verified, d.Conflict, d.Evidence = false, true, "conflict"
			} else {
				owners[ip] = d
			}
		}
	}
	return devices, nil
}
