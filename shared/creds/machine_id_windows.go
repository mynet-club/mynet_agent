//go:build windows

package creds

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

// Read the same MachineGuid as reg query without starting a console process.
// Preserve the original casing because it is part of the persisted ID input.
func readHardwareID() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer k.Close()
	id, _, err := k.GetStringValue("MachineGuid")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(id)
}
