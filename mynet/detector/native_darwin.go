package detector

import (
	"net"
	"net/netip"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// NativeIPv4Routes returns the unscoped IPv4 forwarding table.
func NativeIPv4Routes() ([]RouteEntry, error) {
	names, err := interfaceNames()
	if err != nil {
		return nil, err
	}
	raw, err := route.FetchRIB(unix.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return nil, err
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, raw)
	if err != nil {
		return nil, err
	}
	var rows []RouteEntry
	for _, msg := range messages {
		m, ok := msg.(*route.RouteMessage)
		if !ok || m.Flags&unix.RTF_UP == 0 || m.Flags&unix.RTF_IFSCOPE != 0 || len(m.Addrs) <= unix.RTAX_NETMASK {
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
			var width int
			bits, width = net.IPMask(mask.IP[:]).Size()
			if width != 32 {
				continue
			}
		}
		row := RouteEntry{Destination: netip.PrefixFrom(netip.AddrFrom4(dst.IP), bits).Masked().String(), Interface: names[m.Index], IsActive: true}
		if gw, ok := m.Addrs[unix.RTAX_GATEWAY].(*route.Inet4Addr); ok {
			row.Gateway = netip.AddrFrom4(gw.IP).String()
		}
		if m.Flags&(unix.RTF_REJECT|unix.RTF_BLACKHOLE) != 0 {
			row.Interface = ""
			row.IsActive = false
		}
		rows = append(rows, row)
	}
	return rows, nil
}
