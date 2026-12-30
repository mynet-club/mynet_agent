//go:build !linux || android

package mynet

import (
	"net/netip"
	"time"
)

func cmdSmartGateway(args []string) int {
	return printJSON(map[string]string{"failure": "智能网关仅支持 Linux 和 OpenWrt 网关"})
}

func retireSmartGateway() error         { return nil }
func syncSmartGatewayOnTunnelUp() error { return nil }

func observeAnswer(string, netip.Addr, []string, time.Duration) {}
