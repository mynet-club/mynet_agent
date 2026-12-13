//go:build darwin

package creds

import (
	"os/exec"
	"strings"
)

// readHardwareID 读取 macOS 原生 IOPlatformUUID（重装 App / 清空 /opt/mynet 后保持不变）。
func readHardwareID() string {
	out, err := exec.Command("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.Contains(line, "IOPlatformUUID") {
			continue
		}
		_, rhs, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		uuid := strings.Trim(strings.TrimSpace(rhs), `"`)
		if uuid != "" {
			return uuid
		}
	}
	return ""
}
