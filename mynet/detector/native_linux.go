package detector

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// NativeIPv4Routes uses the main table only, including negative routes.
func NativeIPv4Routes() ([]RouteEntry, error) { return linuxRoutes(unix.AF_INET) }

func linuxRoutes(family int) ([]RouteEntry, error) {
	names, err := interfaceNames()
	if err != nil {
		return nil, err
	}
	raw, err := syscall.NetlinkRIB(syscall.RTM_GETROUTE, family)
	if err != nil {
		return nil, err
	}
	msgs, err := syscall.ParseNetlinkMessage(raw)
	if err != nil {
		return nil, err
	}
	var rows []RouteEntry
	for _, m := range msgs {
		if m.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
			return nil, fmt.Errorf("route dump interrupted")
		}
		if m.Header.Type != unix.RTM_NEWROUTE {
			continue
		}
		if len(m.Data) < syscall.SizeofRtMsg {
			return nil, fmt.Errorf("truncated route")
		}
		if int(m.Data[0]) != family {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			return nil, err
		}
		table := uint32(m.Data[4])
		dst := netip.IPv4Unspecified()
		if family == unix.AF_INET6 {
			dst = netip.IPv6Unspecified()
		}
		row := RouteEntry{IsActive: true, Type: "unicast"}
		row.Protocol = map[byte]string{unix.RTPROT_KERNEL: "kernel", unix.RTPROT_STATIC: "static", unix.RTPROT_DHCP: "dhcp", unix.RTPROT_RA: "ra"}[m.Data[5]]
		row.Scope = map[byte]string{unix.RT_SCOPE_LINK: "link", unix.RT_SCOPE_HOST: "host"}[m.Data[6]]
		for _, a := range attrs {
			switch a.Attr.Type {
			case unix.RTA_DST, unix.RTA_GATEWAY:
				addr, ok := netip.AddrFromSlice(a.Value)
				if !ok || addr.BitLen() != dst.BitLen() {
					return nil, fmt.Errorf("invalid route address")
				}
				if a.Attr.Type == unix.RTA_DST {
					dst = addr
				} else {
					row.Gateway = addr.String()
				}
			case unix.RTA_TABLE, unix.RTA_OIF, unix.RTA_PRIORITY:
				if len(a.Value) < 4 {
					return nil, fmt.Errorf("invalid route attribute")
				}
				value := binary.NativeEndian.Uint32(a.Value)
				switch a.Attr.Type {
				case unix.RTA_TABLE:
					table = value
				case unix.RTA_OIF:
					row.Interface = names[int(value)]
				case unix.RTA_PRIORITY:
					row.Metric = int(value)
				}
			}
		}
		if table != unix.RT_TABLE_MAIN {
			continue
		}
		prefix := netip.PrefixFrom(dst, int(m.Data[1]))
		if !prefix.IsValid() {
			return nil, fmt.Errorf("invalid route prefix")
		}
		row.Destination = prefix.Masked().String()
		if row.Destination == "0.0.0.0/0" {
			row.Type = "default"
		}
		if m.Data[7] != unix.RTN_UNICAST {
			row.Interface = ""
			row.IsActive = false
			row.Type = "non-unicast"
		}
		rows = append(rows, row)
	}
	return rows, nil
}
