package mynet

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"
)

func readPCRoutes() (pcRouteView, error) {
	return parsePCForwardTable(readIPv4ForwardTable())
}

// On Vista and later MIB_IPFORWARDROW.dwForwardMetric1 already includes
// the interface metric. Keep the lowest cost per prefix, first on ties.
func parsePCForwardTable(buf []byte) (pcRouteView, error) {
	if len(buf) < 4 || uint64(binary.LittleEndian.Uint32(buf))*forwardRowSize > uint64(len(buf)-4) {
		return nil, fmt.Errorf("GetIpForwardTable: missing or truncated IPv4 table")
	}
	view := pcRouteView{}
	costs := map[string]uint32{}
	n := binary.LittleEndian.Uint32(buf)
	for buf = buf[4:]; n > 0; n-- {
		row := buf[:forwardRowSize]
		buf = buf[forwardRowSize:]
		bits, width := net.IPMask(row[4:8]).Size()
		if width != 32 {
			return nil, fmt.Errorf("invalid IPv4 route mask")
		}
		prefix := netip.PrefixFrom(netip.AddrFrom4([4]byte(row)), bits).Masked().String()
		metric := binary.LittleEndian.Uint32(row[36:])
		if cost, ok := costs[prefix]; ok && cost <= metric {
			continue
		}
		costs[prefix] = metric
		view[prefix] = strconv.FormatUint(uint64(binary.LittleEndian.Uint32(row[16:])), 10)
	}
	return view, nil
}
