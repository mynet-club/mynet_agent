//go:build windows && netwatch_live

package main

import (
	"net"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsP2PNetAndRenamedWintunAreFiltered(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var p2p net.Interface
	found := false
	for _, iface := range ifaces {
		if strings.EqualFold(iface.Name, "P2PNet") {
			p2p = iface
			found = true
			break
		}
	}
	if !found {
		t.Fatal("expected the Windows test adapter P2PNet")
	}
	if !isPlatformTunnel(p2p) {
		t.Fatal("the real P2PNet adapter must be classified as a tunnel")
	}

	// Preserve the real interface index and emulate the temporary friendly name
	// used by another Wintun adapter. Classification must use the OS ifType.
	renamed := p2p
	renamed.Name = "p1561"
	if !isPlatformTunnel(renamed) {
		t.Fatal("a Wintun interface renamed to p1561 must remain classified as a tunnel")
	}
}

func TestWindowsPhysicalAdapterRemainsInEgressIPCollection(t *testing.T) {
	collected := make(map[string]struct{})
	for _, ip := range collectLocalNonLoopbackIPs() {
		collected[ip] = struct{}{}
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		row := windows.MibIfRow{Index: uint32(iface.Index)}
		if windows.GetIfEntry(&row) != nil ||
			(row.Type != windows.IF_TYPE_ETHERNET_CSMACD && row.Type != windows.IF_TYPE_IEEE80211) {
			continue
		}
		name := strings.ToLower(iface.Name)
		if strings.HasPrefix(name, "utun") || strings.HasPrefix(name, "tun") ||
			strings.HasPrefix(name, "gnb") || strings.HasPrefix(name, "wg") ||
			strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "br-") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ip, _, err := net.ParseCIDR(addr.String())
			if err != nil || ip.To4() == nil || ip.IsLinkLocalUnicast() {
				continue
			}
			if _, ok := collected[ip.String()]; !ok {
				t.Fatal("an eligible physical adapter IPv4 address was dropped from egress collection")
			}
			return
		}
	}
	t.Fatal("expected an up physical adapter with an IPv4 address")
}
