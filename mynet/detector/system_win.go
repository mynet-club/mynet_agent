//go:build windows

package detector

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

type WindowsSystemDetector struct{}

func NewWindowsSystemDetector() *WindowsSystemDetector { return &WindowsSystemDetector{} }

func (d *WindowsSystemDetector) DetectSystem(ctx DetectionContext) (*SystemInfo, error) {
	info := &SystemInfo{
		OS:           "windows",
		Architecture: runtime.GOARCH,
		Properties:   map[string]string{},
	}
	_ = ctx
	if hn, err := os.Hostname(); err == nil {
		info.Hostname = hn
	}
	d.detectVersion(info)
	return info, nil
}

func (d *WindowsSystemDetector) GetCacheKey() string { return "system:windows" }
func (d *WindowsSystemDetector) IsSupported() bool   { return runtime.GOOS == "windows" }

// registerPlatformSystem 供 factory_other.go（!linux）调用。
func registerPlatformSystem(f *DetectorFactory, platform string) {
	f.RegisterSystemDetector(platform, func() SystemDetector {
		return NewWindowsSystemDetector()
	})
}

func (d *WindowsSystemDetector) detectVersion(info *SystemInfo) {
	v := windows.RtlGetVersion()
	info.Kernel = fmt.Sprintf("%d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber)
	info.Properties["build"] = strconv.Itoa(int(v.BuildNumber))
	info.Version = info.Kernel + " (build " + info.Properties["build"] + ")"
	info.Uptime = windows.DurationSinceBoot()
	info.Distribution = "windows"
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return
	}
	defer key.Close()
	if name, _, err := key.GetStringValue("ProductName"); err == nil && name != "" {
		// Windows 11 may still advertise Windows 10 in CurrentVersion.
		if v.ProductType == 1 && v.BuildNumber >= 22000 {
			name = strings.Replace(name, "Windows 10", "Windows 11", 1)
		}
		info.Distribution = strings.TrimPrefix(name, "Microsoft ")
	}
}
