//go:build windows

package detector

import (
	"net"
	"runtime"
	"strings"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

type WindowsRoutingDetector struct{}

func (d *WindowsRoutingDetector) DetectRouting(ctx DetectionContext) (*RoutingInfo, error) {
	info := &RoutingInfo{}
	_ = ctx
	winInterfaces(info)
	_ = winRoutes(info) // 路由拿不到就只报接口，不整单失败
	for _, r := range info.Routes {
		if r.Destination == "0.0.0.0/0" {
			info.DefaultGateway = r.Gateway
			info.DefaultIface = r.Interface
			break
		}
	}
	// 默认接口：网关所在接口；找不到就留空，不瞎猜
	if info.DefaultIface != "" {
		for i := range info.Interfaces {
			if info.Interfaces[i].Name == info.DefaultIface {
				info.Interfaces[i].IsDefault = true
				break
			}
		}
	}
	info.Statistics.TotalInterfaces = len(info.Interfaces)
	info.Statistics.TotalRoutes = len(info.Routes)
	for _, i := range info.Interfaces {
		if i.State == "up" {
			info.Statistics.ActiveInterfaces++
		}
	}
	return info, nil
}

func (d *WindowsRoutingDetector) GetCacheKey() string { return "routing:windows" }
func (d *WindowsRoutingDetector) IsSupported() bool   { return runtime.GOOS == "windows" }

// registerPlatformRouting 供 factory_other.go（!linux）调用。
func registerPlatformRouting(f *DetectorFactory) {
	f.RegisterRoutingDetector("windows", func(SystemDetector) RoutingDetector {
		return &WindowsRoutingDetector{}
	})
}

// winInterfaces 用标准库枚举接口。Windows 上 ifi.Name 是
// 「以太网」/「Wi-Fi」这类友好名，与 Get-NetRoute 的 InterfaceAlias 同源。
func winInterfaces(info *RoutingInfo) {
	ifs, err := net.Interfaces()
	if err != nil {
		return
	}
	for _, ifi := range ifs {
		ni := NetworkInterface{
			Name: ifi.Name,
			MTU:  ifi.MTU,
			MAC:  ifi.HardwareAddr.String(),
			Type: winIfaceType(ifi),
		}
		if ifi.Flags&net.FlagUp != 0 {
			ni.State = "up"
		} else {
			ni.State = "down"
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil {
				continue // 只收 IPv4，与路由表口径一致
			}
			ni.IPs = append(ni.IPs, ipn.IP.String())
		}
		info.Interfaces = append(info.Interfaces, ni)
	}
}

func winIfaceType(ifi net.Interface) string {
	if ifi.Flags&net.FlagLoopback != 0 {
		return "loopback"
	}
	name := strings.ToLower(ifi.Name)
	switch {
	case strings.Contains(name, "wi-fi") || strings.Contains(name, "wireless") || strings.Contains(name, "wlan"):
		return "wifi"
	case strings.Contains(name, "vpn") || strings.Contains(name, "tap") || strings.Contains(name, "wintun") || strings.Contains(name, "gnb"):
		return "vpn"
	default:
		return "ethernet"
	}
}

func winRoutes(info *RoutingInfo) error {
	// ifIndex → 接口名，路由表只给索引
	idxName := map[int]string{}
	ifs, err := net.Interfaces()
	if err == nil {
		for _, ifi := range ifs {
			idxName[ifi.Index] = ifi.Name
		}
	}

	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return err
	}
	for _, row := range rows {
		gw := row.NextHop.Addr().String()
		if gw == "0.0.0.0" {
			gw = "on-link"
		}
		info.Routes = append(info.Routes, RouteEntry{Destination: row.DestinationPrefix.Prefix().String(), Gateway: gw, Interface: idxName[int(row.InterfaceIndex)], Metric: int(row.Metric), IsActive: true})
	}
	return nil
}
