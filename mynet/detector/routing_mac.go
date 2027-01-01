//go:build darwin

package detector

import (
	"runtime"
	"strings"
)

// DarwinRoutingDetector — 从旧 tools/routing 的 Darwin 分支收敛而来（F-1）。
// 类型对齐 detector.RoutingInfo，不再维护第二套 RouteInfo。
type DarwinRoutingDetector struct{}

func (d *DarwinRoutingDetector) DetectRouting(ctx DetectionContext) (*RoutingInfo, error) {
	info := &RoutingInfo{}
	_ = ctx
	rows, err := NativeIPv4Routes()
	if err != nil {
		return info, err
	}
	info.Routes = rows
	for _, r := range rows {
		if r.Destination == "0.0.0.0/0" && r.IsActive {
			info.DefaultGateway = r.Gateway
			info.DefaultIface = r.Interface
			break
		}
	}
	info.Interfaces, err = nativeInterfaces(func(name string) string {
		if strings.HasPrefix(name, "utun") || strings.HasPrefix(name, "tun") || strings.HasPrefix(name, "wg") {
			return "vpn"
		}
		return "ethernet"
	})
	if err != nil {
		return info, err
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

func (d *DarwinRoutingDetector) GetCacheKey() string { return "routing:darwin" }
func (d *DarwinRoutingDetector) IsSupported() bool   { return runtime.GOOS == "darwin" }

// registerPlatformRouting 供 factory_other.go（!linux）调用。
func registerPlatformRouting(f *DetectorFactory) {
	f.RegisterRoutingDetector("darwin", func(SystemDetector) RoutingDetector {
		return &DarwinRoutingDetector{}
	})
}
