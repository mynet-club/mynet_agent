package mynet

import (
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

func statusRouteProbes() (func(string) bool, func(string) bool) {
	exists := ipv4RouteProbe(readIPv4ForwardTable)
	return exists, exists
}

func osRouteExists(dest string) bool {
	return ipv4RouteProbe(readIPv4ForwardTable)(dest)
}

func localRouteExists(host string) bool {
	return osRouteExists(host)
}
