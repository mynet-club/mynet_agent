package mynet

import (
	"encoding/binary"
	"net/netip"
	"sync"
)

// MIB_IPFORWARDTABLE has a DWORD count followed by rows of 14 DWORDs.
// Destination and mask are the first two fields, both in network byte order.
const forwardRowSize = 14 * 4

func ipv4RouteProbe(read func() []byte) func(string) bool {
	// Scope the snapshot to one status computation, including failed reads.
	load := sync.OnceValue(func() map[netip.Prefix]bool {
		buf := read()
		if len(buf) < 4 {
			return nil
		}
		n := binary.LittleEndian.Uint32(buf)
		buf = buf[4:]
		if uint64(n)*forwardRowSize > uint64(len(buf)) {
			return nil
		}
		routes := make(map[netip.Prefix]bool, n)
		for ; n > 0; n-- {
			addr := netip.AddrFrom4([4]byte(buf[:4]))
			mask := binary.BigEndian.Uint32(buf[4:8])
			bits := 0
			for mask&0x80000000 != 0 {
				bits++
				mask <<= 1
			}
			if mask == 0 {
				routes[netip.PrefixFrom(addr, bits).Masked()] = true
			}
			buf = buf[forwardRowSize:]
		}
		return routes
	})
	return func(dest string) bool {
		if addr, err := netip.ParseAddr(dest); err == nil {
			return addr.Is4() && load()[netip.PrefixFrom(addr, 32)]
		}
		prefix, err := netip.ParsePrefix(dest)
		return err == nil && prefix.Addr().Is4() && load()[prefix.Masked()]
	}
}
