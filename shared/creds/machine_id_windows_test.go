package creds

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestNativeMachineGuidWithoutPATH(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	v, _, err := k.GetStringValue("MachineGuid")
	if err != nil || strings.TrimSpace(v) == "" {
		t.Fatal("system MachineGuid unavailable")
	}
	if got := readHardwareID(); got != strings.TrimSpace(v) {
		t.Fatal("native machine identity differs from the existing registry view")
	}
}
