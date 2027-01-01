package mynet

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
)

// COM Rules.Add would persist a local rule. Keep the ActiveStore writer
// for installation, repair and removal only.
func applyPCIPv6Guard(g *pcIPv6Guard, enable bool) error {
	if enable {
		ready, err := windowsIPv6Ready()
		if err != nil || ready {
			return err
		}
	}
	return g.apply("windows", enable, func(argv []string, in string) (string, error) { return runProxyFirewall(false, argv, in) })
}

func checkFirewallRules(check func(*ole.IDispatch) (bool, error)) (bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED)
	// S_FALSE also requires a matching CoUninitialize.
	if err != nil && !oleCode(err, 1) {
		return false, err
	}
	defer ole.CoUninitialize()
	obj, err := oleutil.CreateObject("HNetCfg.FwPolicy2")
	if err != nil {
		return false, err
	}
	defer obj.Release()
	policy, err := obj.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return false, err
	}
	defer policy.Release()
	for _, profile := range []int32{1, 2, 4} { // domain, private, public
		if err := requireFirewallProperty(policy, "FirewallEnabled", true, profile); err != nil {
			return false, err
		}
	}
	rules, err := oleutil.GetProperty(policy, "Rules")
	if err != nil {
		return false, err
	}
	defer rules.Clear()
	if rules.ToIDispatch() == nil {
		return false, fmt.Errorf("Windows firewall rules unavailable")
	}
	collection, err := rules.ToIDispatch().QueryInterface(ole.NewGUID("{9C4C6277-5027-441E-AFAE-CA1F542DA009}"))
	if err != nil {
		return false, err
	}
	defer collection.Release()
	return check(collection)
}

func windowsIPv6Ready() (bool, error) {
	return checkFirewallRules(func(collection *ole.IDispatch) (bool, error) {
		missing := false
		for i, direction := range []string{"Inbound", "Outbound"} {
			ok, err := checkBlockRule(collection, "MyNet-PC-Global-IPv6-"+direction, int32(i+1))
			if err != nil {
				return false, err
			}
			if !ok {
				missing = true
			}
		}
		return !missing, nil
	})
}

func checkBlockRule(collection *ole.IDispatch, name string, direction int32) (bool, error) {
	r, err := firewallRule(collection, name)
	if err != nil || r == nil {
		return false, err
	}
	defer r.Release()
	for _, p := range []struct {
		key   string
		value any
	}{{"Enabled", true}, {"Action", int32(0)}, {"Direction", direction}} {
		if err := requireFirewallProperty(r, p.key, p.value); err != nil {
			return false, fmt.Errorf("%s: %w", name, err)
		}
	}
	return true, nil
}

func oleCode(err error, code uintptr) bool {
	e, ok := err.(*ole.OleError)
	return ok && e.Code() == code
}

func requireFirewallProperty(d *ole.IDispatch, key string, want any, args ...any) error {
	v, err := oleutil.GetProperty(d, key, args...)
	if err != nil {
		return fmt.Errorf("Windows firewall %s: %w", key, err)
	}
	defer v.Clear()
	if v.Value() != want {
		return fmt.Errorf("Windows firewall %s: got %v, want %v", key, v.Value(), want)
	}
	return nil
}

// INetFwRules::Item preserves ERROR_FILE_NOT_FOUND, which IDispatch.Invoke
// wraps in a generic DISP_E_EXCEPTION. Layout from netfw.h.
func firewallRule(rules *ole.IDispatch, name string) (*ole.IDispatch, error) {
	type rulesVtbl struct {
		ole.IDispatchVtbl
		count, add, remove, item uintptr
	}
	v := (*rulesVtbl)(unsafe.Pointer(rules.RawVTable))
	bstr := ole.SysAllocString(name)
	if bstr == nil {
		return nil, fmt.Errorf("allocate firewall rule name")
	}
	defer ole.SysFreeString(bstr)
	var rule *ole.IDispatch
	hr, _, _ := syscall.SyscallN(v.item, uintptr(unsafe.Pointer(rules)), uintptr(unsafe.Pointer(bstr)), uintptr(unsafe.Pointer(&rule)))
	if uint32(hr) == 0x80070002 {
		return nil, nil
	}
	if uint32(hr) != 0 || rule == nil {
		return nil, fmt.Errorf("INetFwRules.Item(%s): HRESULT %#x", name, uint32(hr))
	}
	return rule, nil
}
