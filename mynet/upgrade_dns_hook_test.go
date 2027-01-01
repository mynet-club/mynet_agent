package mynet

import (
	"github.com/mynet-club/mynet_agent/shared/config"
	"runtime"
	"testing"
)

func TestUpgradeHookCommand(t *testing.T) {
	for command, want := range map[string]string{
		"/opt/mynet/bin/mynet proxy dns-hook start --listen 127.0.0.1:5353":    "127.0.0.1:5353",
		`"/path with spaces/mynet.exe" proxy dns-hook start --listen [::1]:53`: "[::1]:53",
		"/bin/other proxy dns-hook start --listen 127.0.0.1:53":                "",
		"mynet proxy dns-hook stop":                                            "",
	} {
		if got := hookListenFromCommand(command); got != want {
			t.Fatalf("%s: %s", command, got)
		}
	}
}
func TestUpgradeDNSHookRespectsInterruption(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	t.Setenv("MYNET_DATA_HOME", "")
	t.Setenv("MYNET_CONFIG_HOME", "")
	if runtime.GOOS == "linux" && !builtForOpenWrt {
		if err := config.SaveRuntimeMode("linux", false, "pc"); err != nil {
			t.Fatal(err)
		}
	}
	for _, wanted := range []bool{false, true} {
		if err := SetDNSHookWanted(wanted); err != nil {
			t.Fatal(err)
		}
		if wanted {
			if err := recordHookDNSInterruption(); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := UpgradeDNSHook("start", "does-not-exist", DNSHookListenDefault); err != nil {
			t.Fatal(err)
		}
		if DNSHookWanted() != wanted || hookDNSInterrupted() != wanted {
			t.Fatal("upgrade changed intent")
		}
	}
}
