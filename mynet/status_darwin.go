package mynet

import (
	"encoding/binary"
	"net"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func procUptimeSec(pid int) int64 {
	p, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || p.Proc.P_starttime.Sec <= 0 {
		return 0
	}
	return max(0, time.Now().Unix()-p.Proc.P_starttime.Sec)
}

// NET_RT_IFLIST2 carries 64-bit byte counters even on utun interfaces.
func ifaceStats(name string) (int64, int64, int, bool) {
	nic, err := net.InterfaceByName(name)
	if err != nil {
		return 0, 0, 0, false
	}
	b, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBType(unix.NET_RT_IFLIST2), nic.Index)
	if err != nil {
		return 0, 0, 0, false
	}
	var hdr unix.IfMsghdr2
	order := binary.NativeEndian
	for len(b) >= 4 {
		n := int(order.Uint16(b))
		if n < 4 || n > len(b) {
			break
		}
		if b[3] == unix.RTM_IFINFO2 && n >= unix.SizeofIfMsghdr2 && int(order.Uint16(b[unsafe.Offsetof(hdr.Index):])) == nic.Index {
			data := b[unsafe.Offsetof(hdr.Data):n]
			return int64(order.Uint64(data[unsafe.Offsetof(hdr.Data.Ibytes):])), int64(order.Uint64(data[unsafe.Offsetof(hdr.Data.Obytes):])), int(order.Uint32(data[unsafe.Offsetof(hdr.Data.Mtu):])), true
		}
		b = b[n:]
	}
	return 0, 0, 0, false
}

func readRouteTable() *routeTable {
	r := new(routeTable)
	b, err := route.FetchRIB(unix.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return r
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, b)
	if err != nil {
		return r
	}
	for _, msg := range messages {
		m, ok := msg.(*route.RouteMessage)
		if !ok || m.Flags&unix.RTF_UP == 0 || m.Flags&(unix.RTF_REJECT|unix.RTF_BLACKHOLE) != 0 || len(m.Addrs) <= unix.RTAX_NETMASK {
			continue
		}
		dst, ok := m.Addrs[unix.RTAX_DST].(*route.Inet4Addr)
		if !ok {
			continue
		}
		bits := 32
		if m.Flags&unix.RTF_HOST == 0 {
			mask, ok := m.Addrs[unix.RTAX_NETMASK].(*route.Inet4Addr)
			if !ok {
				continue
			}
			var total int
			bits, total = net.IPMask(mask.IP[:]).Size()
			if total != 32 {
				continue
			}
		}
		var via netip.Addr
		if gw, ok := m.Addrs[unix.RTAX_GATEWAY].(*route.Inet4Addr); ok {
			via = netip.AddrFrom4(gw.IP)
		}
		r.add(netip.PrefixFrom(netip.AddrFrom4(dst.IP), bits), via, m.Index)
	}
	return r
}
