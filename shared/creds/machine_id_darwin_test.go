//go:build darwin

package creds

import (
	"os/exec"
	"strings"
	"testing"
)

func TestNativePlatformUUIDMatchesLegacySource(t *testing.T) {
	out, err := exec.Command("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, `"IOPlatformUUID"`) {
			_, rhs, _ := strings.Cut(line, "=")
			if uuid := readHardwareID(); uuid == "" || uuid != strings.Trim(strings.TrimSpace(rhs), `"`) {
				t.Fatal("IOKit UUID differs from the legacy machine identity source")
			}
			return
		}
	}
	t.Skip("no platform UUID exposed")
}
