//go:build darwin

package main

import (
	"strings"

	"golang.org/x/sys/unix"
)

func readHostCPUModel() string {
	if s, err := unix.Sysctl("machdep.cpu.brand_string"); err == nil && strings.TrimSpace(s) != "" {
		return strings.TrimSpace(s)
	}
	if s, err := unix.Sysctl("hw.model"); err == nil && strings.TrimSpace(s) != "" {
		return strings.TrimSpace(s)
	}
	return ""
}

func readHostMemoryTotalMB() int {
	if bytes, err := unix.SysctlUint64("hw.memsize"); err == nil && bytes > 0 {
		return int(bytes / (1024 * 1024))
	}
	return 0
}
