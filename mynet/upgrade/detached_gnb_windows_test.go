package upgrade

import (
	"os"
	"testing"
)

func TestDetachedGNBPaths(t *testing.T) {
	root := `C:\ProgramData\MyNet`
	for i, p := range []string{`C:\ProgramData\MYNET\generations\tx-a1\bin\gnb.exe`, `C:\Temp\generations\tx-a1\bin\gnb.exe`, `C:\ProgramData\MyNet\gnb.exe`, `C:\ProgramData\MyNet\generations\tx-1\bin\other.exe`} {
		if managedGNBPath(root, p) != (i == 0) {
			t.Fatal(p)
		}
	}
}
func TestDetachedGNBIntegration(t *testing.T) {
	if os.Getenv("MYNET_TEST_ACTIVE_GNB") != "1" {
		t.Skip("needs running native Windows GNB")
	}
	if err := controlV2("is-active", "mynet_gnb"); err != nil {
		t.Fatal(err)
	}
	if err := detachedGNBActive(defaultManagedRootV2(), true); err != nil {
		t.Fatal(err)
	}
}
