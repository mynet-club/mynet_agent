package mynet

import (
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32Metrics = windows.NewLazySystemDLL("kernel32.dll")
	getSystemTimes  = kernel32Metrics.NewProc("GetSystemTimes")
	memoryStatus    = kernel32Metrics.NewProc("GlobalMemoryStatusEx")
)

func collectPlatformSystemMetrics(m *Metrics) {
	// MEMORYSTATUSEX
	var mem struct {
		Length, Load                                                                                         uint32
		TotalPhys, AvailPhys, TotalPageFile, AvailPageFile, TotalVirtual, AvailVirtual, AvailExtendedVirtual uint64
	}
	mem.Length = uint32(unsafe.Sizeof(mem))
	if ok, _, _ := memoryStatus.Call(uintptr(unsafe.Pointer(&mem))); ok != 0 {
		m.System.MemTotalMB = mem.TotalPhys >> 20
		m.System.MemUsedMB = (mem.TotalPhys - mem.AvailPhys) >> 20
	} else {
		m.Notes = append(m.Notes, "GlobalMemoryStatusEx failed")
	}
	m.System.UptimeSec = int64(windows.DurationSinceBoot() / time.Second)
	m.System.CPUPercent = sampleCPU(windowsTicks)
	m.Notes = append(m.Notes, "windows 无 loadavg，load1 恒 0")
}

func windowsTicks() (cpuJiffies, bool) {
	var idle, kernel, user uint64
	ok, _, _ := getSystemTimes.Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user)))
	// Kernel time already includes idle time.
	return cpuJiffies{total: kernel + user, idle: idle}, ok != 0
}

func diskUsedPercent(_ string) float64 {
	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = "C:"
	}
	path, err := windows.UTF16PtrFromString(drive + "\\")
	if err != nil {
		return 0
	}
	var avail, total, free uint64
	if windows.GetDiskFreeSpaceEx(path, &avail, &total, &free) != nil || total == 0 || free > total {
		return 0
	}
	return round2(100 * float64(total-free) / float64(total))
}
