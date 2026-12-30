package mynet

import (
	"net"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsIfaceBytes(t *testing.T) {
	for _, name := range []string{"", " \t", "*", "missing\x00iface"} {
		if rx, tx, mtu, ok := windowsIfaceBytes(name); ok || rx != 0 || tx != 0 || mtu != 0 {
			t.Errorf("unexpected counters for %q", name)
		}
	}
	nics, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, nic := range nics {
		if nic.Flags&net.FlagLoopback == 0 {
			continue
		}
		if _, _, mtu, ok := windowsIfaceBytes(nic.Name); !ok || mtu <= 0 {
			t.Fatalf("loopback %q: mtu=%d ok=%v", nic.Name, mtu, ok)
		}
		return
	}
	t.Skip("no loopback adapter")
}

func TestWindowsIfaceCounters(t *testing.T) {
	row := windows.MibIfRow2{InOctets: 1<<40 + 1, OutOctets: 1<<42 + 2, Mtu: 1420}
	for _, name := range []string{"以太网", "P2PNet", "arthur-win"} {
		alias, err := windows.UTF16FromString(name)
		if err != nil {
			t.Fatal(err)
		}
		copy(row.Alias[:], alias)
		if rx, tx, mtu, ok := windowsIfaceCounters(name, &row); !ok || rx != 1<<40+1 || tx != 1<<42+2 || mtu != 1420 {
			t.Errorf("%q: %d %d %d %v", name, rx, tx, mtu, ok)
		}
		for _, other := range []string{name + " ", "*", name + "2"} {
			if _, _, _, ok := windowsIfaceCounters(other, &row); ok {
				t.Errorf("matched %q as %q", other, name)
			}
		}
	}
}
