package mynet

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var getIPForwardTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetIpForwardTable")

func readIPv4ForwardTable() []byte {
	// Start with room for typical hosts. Retry if routes change during sizing.
	size := uint32(4 + 256*forwardRowSize)
	for attempt := 0; attempt < 3 && size >= 4; attempt++ {
		buf := make([]byte, size)
		rc, _, _ := getIPForwardTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
		switch syscall.Errno(rc) {
		case 0:
			return buf
		case windows.ERROR_INSUFFICIENT_BUFFER:
			continue
		default:
			return nil
		}
	}
	return nil
}

func statusRouteProbes() (func(string) bool, func(string) bool, func() string) {
	read := sync.OnceValue(readIPv4ForwardTable)
	exists := ipv4RouteProbe(read)
	return exists, exists, func() string { return windowsRouteText(read()) }
}

func osRouteExists(dest string) bool {
	return ipv4RouteProbe(readIPv4ForwardTable)(dest)
}

func localRouteExists(host string) bool {
	return osRouteExists(host)
}

// Windows does not support the BSD netstat/route switches. Read MIB_IPFORWARDROW directly.
func windowsRouteText(b []byte) string {
	if len(b) < 4 {
		return ""
	}
	count := binary.LittleEndian.Uint32(b)
	b = b[4:]
	if uint64(count)*forwardRowSize > uint64(len(b)) {
		return ""
	}
	var out strings.Builder
	out.WriteString("Destination     Mask            Gateway         IfIndex Metric\n")
	for ; count > 0 && out.Len() < 8000; count-- {
		fmt.Fprintf(&out, "%-15s %-15s %-15s %7d %d\n", netip.AddrFrom4([4]byte(b)), netip.AddrFrom4([4]byte(b[4:])), netip.AddrFrom4([4]byte(b[12:])), binary.LittleEndian.Uint32(b[16:]), binary.LittleEndian.Uint32(b[36:]))
		b = b[forwardRowSize:]
	}
	return clipText(out.String(), 8000)
}
