package mynet

import (
	"fmt"
	"sync"

	"github.com/ebitengine/purego"
)

// Bind the public SystemConfiguration and CoreFoundation APIs once. Each
// check opens a fresh preferences session so service changes are visible.
type macDNSAPI struct {
	stringNew                                      func(uintptr, string, uint32) uintptr
	stringGet                                      func(uintptr, *byte, int64, uint32) bool
	release                                        func(uintptr)
	typeID                                         func(uintptr) uintptr
	stringType, arrayType, dictType                func() uintptr
	count                                          func(uintptr) int64
	at                                             func(uintptr, int64) uintptr
	get                                            func(uintptr, uintptr) uintptr
	prefs                                          func(uintptr, uintptr, uintptr) uintptr
	current, services, iface, device, name, config func(uintptr) uintptr
	enabled                                        func(uintptr) bool
	protocol, storeValue                           func(uintptr, uintptr) uintptr
}

var macSystemConfig = sync.OnceValues(func() (*macDNSAPI, error) {
	lib, err := purego.Dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration", purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return nil, err
	}
	a := new(macDNSAPI)
	for key, fn := range map[string]any{
		"CFStringCreateWithCString": &a.stringNew, "CFStringGetCString": &a.stringGet, "CFRelease": &a.release,
		"CFGetTypeID": &a.typeID, "CFStringGetTypeID": &a.stringType, "CFArrayGetTypeID": &a.arrayType, "CFDictionaryGetTypeID": &a.dictType,
		"CFArrayGetCount": &a.count, "CFArrayGetValueAtIndex": &a.at, "CFDictionaryGetValue": &a.get,
		"SCPreferencesCreate": &a.prefs, "SCNetworkSetCopyCurrent": &a.current, "SCNetworkSetCopyServices": &a.services,
		"SCNetworkServiceGetEnabled": &a.enabled, "SCNetworkServiceGetInterface": &a.iface, "SCNetworkInterfaceGetBSDName": &a.device,
		"SCNetworkServiceGetName": &a.name, "SCNetworkServiceCopyProtocol": &a.protocol, "SCNetworkProtocolGetConfiguration": &a.config,
		"SCDynamicStoreCopyValue": &a.storeValue,
	} {
		sym, err := purego.Dlsym(lib, key)
		if err != nil {
			purego.Dlclose(lib)
			return nil, err
		}
		purego.RegisterFunc(fn, sym)
	}
	return a, nil
})

const cfUTF8 = 0x08000100

func (a *macDNSAPI) text(v uintptr) string {
	var b [1024]byte
	if v == 0 || a.typeID(v) != a.stringType() || !a.stringGet(v, &b[0], int64(len(b)), cfUTF8) {
		return ""
	}
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return ""
}

func (a *macDNSAPI) servers(dict uintptr) ([]string, error) {
	if dict == 0 {
		return nil, nil
	}
	if a.typeID(dict) != a.dictType() {
		return nil, fmt.Errorf("invalid DNS dictionary")
	}
	key := a.stringNew(0, "ServerAddresses", cfUTF8)
	if key == 0 {
		return nil, fmt.Errorf("DNS key unavailable")
	}
	defer a.release(key)
	values := a.get(dict, key)
	if values == 0 {
		return nil, nil
	}
	if a.typeID(values) != a.arrayType() {
		return nil, fmt.Errorf("invalid DNS addresses")
	}
	var result []string
	for i, n := int64(0), a.count(values); i < n; i++ {
		value := a.text(a.at(values, i))
		if value == "" {
			return nil, fmt.Errorf("invalid DNS address")
		}
		result = append(result, value)
	}
	return result, nil
}

// Read live state independently of saved service settings.
func macGlobalDNS() ([]string, error) {
	a, err := macSystemConfig()
	if err != nil {
		return nil, err
	}
	key := a.stringNew(0, "State:/Network/Global/DNS", cfUTF8)
	if key == 0 {
		return nil, fmt.Errorf("DNS state key unavailable")
	}
	defer a.release(key)
	state := a.storeValue(0, key)
	if state == 0 {
		return nil, fmt.Errorf("global DNS unavailable")
	}
	defer a.release(state)
	return a.servers(state)
}

func macActiveDNS(active map[string]bool) (map[string][]string, error) {
	a, err := macSystemConfig()
	if err != nil {
		return nil, err
	}
	label := a.stringNew(0, "MyNet", cfUTF8)
	if label == 0 {
		return nil, fmt.Errorf("DNS preferences label unavailable")
	}
	defer a.release(label)
	prefs := a.prefs(0, label, 0)
	if prefs == 0 {
		return nil, fmt.Errorf("SCPreferencesCreate failed")
	}
	defer a.release(prefs)
	set := a.current(prefs)
	if set == 0 {
		return nil, fmt.Errorf("no active network set")
	}
	defer a.release(set)
	services := a.services(set)
	if services == 0 {
		return nil, fmt.Errorf("network services unavailable")
	}
	defer a.release(services)
	dns := a.stringNew(0, "DNS", cfUTF8)
	if dns == 0 {
		return nil, fmt.Errorf("DNS protocol unavailable")
	}
	defer a.release(dns)
	result := map[string][]string{}
	for i, n := int64(0), a.count(services); i < n; i++ {
		svc := a.at(services, i)
		if !a.enabled(svc) {
			continue
		}
		iface := a.iface(svc)
		if iface == 0 || !active[a.text(a.device(iface))] {
			continue
		}
		name := a.text(a.name(svc))
		if name == "" {
			return nil, fmt.Errorf("missing network service name")
		}
		proto := a.protocol(svc, dns)
		if proto == 0 {
			return nil, fmt.Errorf("missing service DNS protocol")
		}
		addresses, err := a.servers(a.config(proto))
		a.release(proto)
		if err != nil {
			return nil, err
		}
		result[name] = addresses
	}
	return result, nil
}
