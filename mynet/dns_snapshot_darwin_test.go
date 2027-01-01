package mynet

import (
	"os"
	"os/exec"
	"reflect"
	"testing"
)

func TestMacNativeDNSLive(t *testing.T) {
	if os.Getenv("MYNET_TEST_NATIVE_DNS") == "" {
		t.Skip("requires connected Mac")
	}
	raw, err := exec.Command("scutil", "--dns").Output()
	if err != nil {
		t.Fatal(err)
	}
	want, err := parseMacPrimaryDNS(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	got, err := macGlobalDNS()
	if err != nil || !reflect.DeepEqual(want, got) {
		t.Fatal("global resolver mismatch", err)
	}
	ops := hookSystemDNSOps()
	path := os.Getenv("PATH")
	t.Setenv("PATH", t.TempDir())
	names, err := ops.list()
	if err != nil || len(names) == 0 {
		t.Fatal("active services", err)
	}
	for _, name := range names {
		values, _, err := ops.read(name)
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", path)
		expected, _, err := readSystemDNS(name)
		if err != nil || !reflect.DeepEqual(expected, values) {
			t.Fatal("service DNS mismatch", err)
		}
		t.Setenv("PATH", t.TempDir())
	}
	t.Log("active services", len(names))
}
