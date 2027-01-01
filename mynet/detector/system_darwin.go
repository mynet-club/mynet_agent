//go:build darwin

package detector

import (
	"os"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// DarwinSystemDetector —— 与 LinuxSystemDetector 能力面对齐。
type DarwinSystemDetector struct{}

func NewDarwinSystemDetector() *DarwinSystemDetector { return &DarwinSystemDetector{} }

func (d *DarwinSystemDetector) GetCacheKey() string { return "system:darwin" }
func (d *DarwinSystemDetector) IsSupported() bool   { return runtime.GOOS == "darwin" }

func (d *DarwinSystemDetector) DetectSystem(ctx DetectionContext) (*SystemInfo, error) {
	info := &SystemInfo{
		OS:           "darwin",
		Distribution: "macOS",
		Architecture: runtime.GOARCH,
		Properties:   map[string]string{},
	}
	if h, err := os.Hostname(); err == nil {
		info.Hostname = h
	}
	info.Version, _ = unix.Sysctl("kern.osproductversion")
	info.Properties["build"], _ = unix.Sysctl("kern.osversion")
	info.Kernel, _ = unix.Sysctl("kern.osrelease")
	if tv, err := unix.SysctlTimeval("kern.boottime"); err == nil {
		info.Uptime = time.Since(time.Unix(tv.Sec, 0))
	}
	info.Properties["platform"] = "macos"
	return info, nil
}

func registerPlatformSystem(f *DetectorFactory, platform string) {
	f.RegisterSystemDetector(platform, func() SystemDetector {
		return NewDarwinSystemDetector()
	})
}
