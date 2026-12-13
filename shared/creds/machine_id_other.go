//go:build !darwin && !linux && !windows

package creds

import (
	"os"
	"strings"
)

func readHardwareID() string {
	for _, p := range []string{"/etc/hostid", "/etc/machine-id"} {
		if b, err := os.ReadFile(p); err == nil {
			if s := strings.TrimSpace(string(b)); s != "" {
				return s
			}
		}
	}
	return ""
}
