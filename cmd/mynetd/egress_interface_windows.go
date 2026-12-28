package main

import (
	"net"
	"strings"

	"golang.org/x/sys/windows"
)

// Wintun uses IF_TYPE_PROP_VIRTUAL (53), which net.Interfaces does not
// expose as FlagPointToPoint. Its friendly name can be set by any client.
func isPlatformTunnel(iface net.Interface) bool {
	const ifTypePropVirtual = 53
	row := windows.MibIfRow{Index: uint32(iface.Index)}
	if windows.GetIfEntry(&row) == nil {
		return row.Type == ifTypePropVirtual || row.Type == windows.IF_TYPE_TUNNEL
	}
	// The row may disappear between enumeration and lookup.
	name := strings.ToLower(iface.Name)
	return name == "p2pnet" || strings.HasPrefix(name, "p2pnet ") ||
		strings.HasPrefix(name, "wintun")
}
