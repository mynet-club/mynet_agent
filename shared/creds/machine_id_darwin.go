//go:build darwin

package creds

import (
	"strings"

	"github.com/ebitengine/purego"
)

// Read the same IOPlatformUUID as ioreg, including in CGO-disabled builds.
// Missing frameworks or properties use the normal persisted identity fallback.
func readHardwareID() string {
	lib, err := purego.Dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", purego.RTLD_LOCAL|purego.RTLD_NOW)
	if err != nil {
		return ""
	}
	defer purego.Dlclose(lib)

	// IOKit links CoreFoundation, so dlsym also searches it through this handle.
	var matching func(string) uintptr
	var getService func(uint32, uintptr) uint32
	var releaseObject func(uint32) int32
	var property func(uint32, uintptr, uintptr, uint32) uintptr
	var newString func(uintptr, string, uint32) uintptr
	var getString func(uintptr, *byte, int64, uint32) bool
	var typeID func(uintptr) uintptr
	var stringTypeID func() uintptr
	var release func(uintptr)
	for name, dst := range map[string]any{
		"IOServiceMatching": &matching, "IOServiceGetMatchingService": &getService,
		"IOObjectRelease": &releaseObject, "IORegistryEntryCreateCFProperty": &property,
		"CFStringCreateWithCString": &newString, "CFStringGetCString": &getString,
		"CFGetTypeID": &typeID, "CFStringGetTypeID": &stringTypeID, "CFRelease": &release,
	} {
		addr, err := purego.Dlsym(lib, name)
		if err != nil {
			return ""
		}
		purego.RegisterFunc(dst, addr)
	}
	match := matching("IOPlatformExpertDevice")
	if match == 0 {
		return ""
	}
	service := getService(0, match) // consumes match
	if service == 0 {
		return ""
	}
	defer releaseObject(service)
	const utf8 = 0x08000100
	key := newString(0, "IOPlatformUUID", utf8)
	if key == 0 {
		return ""
	}
	defer release(key)
	value := property(service, key, 0, 0)
	if value == 0 {
		return ""
	}
	defer release(value)
	var buf [128]byte
	if typeID(value) != stringTypeID() || !getString(value, &buf[0], int64(len(buf)), utf8) {
		return ""
	}
	return strings.TrimSpace(strings.TrimRight(string(buf[:]), "\x00"))
}
