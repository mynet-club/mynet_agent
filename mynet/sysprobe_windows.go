//go:build windows

package mynet

func gnbExeName() string { return "gnb.exe" }

func gnbExtraDirs() []string {
	return []string{`C:\mynet\bin`}
}

func pidAlive(pid int) bool { return processAlive(pid) }
