//go:build windows

package mynet

import (
	"golang.org/x/sys/windows"
	"time"
)

func gnbExeName() string { return "gnb.exe" }

func gnbExtraDirs() []string {
	return []string{`C:\mynet\bin`}
}

func pidAlive(pid int) bool { return processAlive(pid) }

func ifaceStats(name string) (int64, int64, int, bool) { return windowsIfaceBytes(name) }

func procUptimeSec(pid int) int64 {
	if pid <= 0 {
		return 0
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(h)
	var start, end, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &start, &end, &kernel, &user) != nil {
		return 0
	}
	return max(0, int64(time.Since(time.Unix(0, start.Nanoseconds()))/time.Second))
}
