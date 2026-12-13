//go:build windows

package creds

import (
	"os/exec"
	"strings"
)

// readHardwareID 读取 Windows 注册表 HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid。
func readHardwareID() string {
	out, err := exec.Command("reg", "query", `HKLM\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid").Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && strings.EqualFold(fields[0], "MachineGuid") {
			return strings.TrimSpace(fields[len(fields)-1])
		}
	}
	return ""
}
