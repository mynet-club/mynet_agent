package mynet

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/utils"
)

func TestInstallerGatewaySuggestion(t *testing.T) {
	for _, name := range []string{"mynet_windows_amd64_v1@MyNet.Xiawo.ai (1).exe", "MyNet@mynet.xiawo.ai.pkg", "MyNet@mynet.xiawo.ai 2.pkg"} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("MYNET_CONFIG_HOME", filepath.Join(home, "conf"))
			t.Setenv("MYNET_GATEWAYS", "")
			t.Setenv("MYNET_INSTALLER_NAME", name)
			install := func() {
				t.Helper()
				if err := writeGatewaysFile(home, utils.DefaultGateway); err != nil {
					t.Fatal(err)
				}
			}
			install()
			snap := utils.GatewayConfigSnapshot()
			if snap["suggested_host"] != "mynet.xiawo.ai" || snap["gateway"] != utils.DefaultGateway {
				t.Fatal(snap)
			}
			t.Setenv("MYNET_INSTALLER_NAME", "new@other.example.exe")
			install()
			if utils.GatewayConfigSnapshot()["suggested_host"] != "mynet.xiawo.ai" {
				t.Fatal("replaced pending suggestion")
			}
			if _, err := utils.UpdateGatewayFromInput("saved.example"); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(utils.GatewaysFile())
			install()
			after, _ := os.ReadFile(utils.GatewaysFile())
			snap = utils.GatewayConfigSnapshot()
			if string(before) != string(after) || snap["host"] != "saved.example" || snap["suggested_host"] != nil {
				t.Fatal(snap)
			}
			if snap, err := utils.UpdateGatewayFromInput("gw.mynet.club"); err != nil || snap["suggested_host"] != nil {
				t.Fatal(snap, err)
			}
		})
	}
}

func TestInstallerGatewayFallback(t *testing.T) {
	for _, name := range []string{"-", "MyNet.exe", "client@.test.pkg", "client@127.0.0.1.exe", "client@x..test.pkg", "client@-bad.test.pkg", "client@x.test:80.exe", "client@bad@x.test.exe", "client@x.test.dmg", "client@x.test/evil.pkg"} {
		home := t.TempDir()
		t.Setenv("MYNET_CONFIG_HOME", filepath.Join(home, "conf"))
		t.Setenv("MYNET_GATEWAYS", "")
		t.Setenv("MYNET_INSTALLER_NAME", name)
		if err := writeGatewaysFile(home, utils.DefaultGateway); err != nil {
			t.Fatal(err)
		}
		if snap := utils.GatewayConfigSnapshot(); snap["suggested_host"] != nil || snap["gateway"] != utils.DefaultGateway {
			t.Fatal(name, snap)
		}
	}
}

func TestInstallerKeepsLegacyGateway(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "conf")
	t.Setenv("MYNET_CONFIG_HOME", dir)
	t.Setenv("MYNET_GATEWAYS", "")
	t.Setenv("MYNET_INSTALLER_NAME", "client@new.example.pkg")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "agent.json"), []byte(`{"gateway":"wss://legacy.example"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeGatewaysFile(home, utils.DefaultGateway); err != nil {
		t.Fatal(err)
	}
	if snap := utils.GatewayConfigSnapshot(); snap["host"] != "legacy.example" || snap["suggested_host"] != nil {
		t.Fatal(snap)
	}
}
