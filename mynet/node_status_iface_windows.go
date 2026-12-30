//go:build windows

package mynet

import (
	"net"
	"strings"

	"golang.org/x/sys/windows"
)

// Windows 的 net.Interface.Name 是适配器别名。按索引读取后再核对别名，
// 避免两次查询之间网卡被重建、索引被复用时返回其他网卡的计数。
func windowsIfaceBytes(iface string) (rx, tx int64, mtu int, ok bool) {
	if strings.TrimSpace(iface) == "" {
		return 0, 0, 0, false
	}
	nic, err := net.InterfaceByName(iface)
	if err != nil {
		return 0, 0, 0, false
	}
	row := windows.MibIfRow2{InterfaceIndex: uint32(nic.Index)}
	if err := windows.GetIfEntry2Ex(windows.MibIfEntryNormal, &row); err != nil {
		return 0, 0, 0, false
	}
	return windowsIfaceCounters(iface, &row)
}

func windowsIfaceCounters(iface string, row *windows.MibIfRow2) (rx, tx int64, mtu int, ok bool) {
	if windows.UTF16ToString(row.Alias[:]) != iface {
		return 0, 0, 0, false
	}
	return int64(row.InOctets), int64(row.OutOctets), int(row.Mtu), true
}
