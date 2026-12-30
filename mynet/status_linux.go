package mynet

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func ifaceStats(iface string) (rx, tx int64, mtu int, ok bool) {
	if iface == "" || filepath.Base(iface) != iface || iface == ".." || iface == "." {
		return 0, 0, 0, false
	}
	// Linux：/sys/class/net/<if>/statistics/{rx,tx}_bytes
	if b, err := os.ReadFile(filepath.Join("/sys/class/net", iface, "statistics", "rx_bytes")); err == nil {
		rx, _ = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		if b, err := os.ReadFile(filepath.Join("/sys/class/net", iface, "statistics", "tx_bytes")); err == nil {
			tx, _ = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		}
		if b, err := os.ReadFile(filepath.Join("/sys/class/net", iface, "mtu")); err == nil {
			mtu, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		}
		return rx, tx, mtu, true
	}
	return 0, 0, 0, false
}

// Compare /proc start ticks with CLOCK_BOOTTIME. Container runtimes may
// virtualize /proc/uptime separately from the per-process stat files.
func procUptimeSec(pid int) int64 {
	st, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0
	}
	i := strings.LastIndexByte(string(st), ')')
	if i < 0 {
		return 0
	}
	fields := strings.Fields(string(st[i+1:]))
	if len(fields) <= 19 {
		return 0
	}
	start, err := strconv.ParseInt(fields[19], 10, 64)
	var now unix.Timespec
	if err != nil || start <= 0 || unix.ClockGettime(unix.CLOCK_BOOTTIME, &now) != nil {
		return 0
	}
	return max(0, (now.Nano()/10000000-start)/100) // Linux USER_HZ = 100
}

func readRouteTable() *routeTable {
	r := new(routeTable)
	raw, err := syscall.NetlinkRIB(syscall.RTM_GETROUTE, syscall.AF_INET)
	if err != nil {
		return r
	}
	messages, err := syscall.ParseNetlinkMessage(raw)
	if err != nil {
		return r
	}
	for _, m := range messages {
		if m.Header.Type != syscall.RTM_NEWROUTE || len(m.Data) < syscall.SizeofRtMsg || m.Data[0] != syscall.AF_INET {
			continue
		}
		if m.Data[7] != syscall.RTN_UNICAST && m.Data[7] != syscall.RTN_LOCAL {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			continue
		}
		table := uint32(m.Data[4])
		var dst, gw netip.Addr
		var index int
		for _, a := range attrs {
			if len(a.Value) < 4 {
				continue
			}
			switch a.Attr.Type {
			case syscall.RTA_DST:
				dst = netip.AddrFrom4([4]byte(a.Value))
			case syscall.RTA_GATEWAY:
				gw = netip.AddrFrom4([4]byte(a.Value))
			case syscall.RTA_OIF:
				index = int(binary.NativeEndian.Uint32(a.Value))
			case syscall.RTA_TABLE:
				table = binary.NativeEndian.Uint32(a.Value)
			}
		}
		if table != syscall.RT_TABLE_MAIN && table != syscall.RT_TABLE_LOCAL {
			continue
		}
		if m.Data[1] == 0 {
			dst = netip.IPv4Unspecified()
		}
		r.add(netip.PrefixFrom(dst, int(m.Data[1])), gw, index)
	}
	return r
}
