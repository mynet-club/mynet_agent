package main

import (
	"golang.org/x/sys/windows"
	"unsafe"
)

func hostIPv4Forwarding() (int, bool) {
	// MIB_IPSTATS consists of 23 DWORDs. dwForwarding is the first.
	var stats [23]uint32
	get := windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetIpStatistics")
	if get.Find() != nil {
		return 0, false
	}
	result, _, _ := get.Call(uintptr(unsafe.Pointer(&stats)))
	if result != 0 {
		return 0, false
	}
	switch stats[0] {
	case 1:
		return 1, true
	case 2:
		return 0, true
	}
	return 0, false
}
