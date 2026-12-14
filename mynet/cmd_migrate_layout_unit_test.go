package mynet

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRewriteGnbUnitAlsoRealignsExecStartPre(t *testing.T) {
	home := t.TempDir()
	// Set active online mode so gnbConfPath(home) resolves to <home>/conf/online/5712707667856055
	confDir := filepath.Join(home, "conf")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "mode.json"), []byte(`{"mode":"online","tenant_id":"9007199254740991","node_id":"5712707667856055"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	unitFile := filepath.Join(t.TempDir(), "mynet_gnb.service")
	orig := `[Unit]
Description=MyNet gnb tunnel
[Service]
ExecStartPre=/bin/sh -c "test -f /opt/mynet/conf/local/default/node.conf"
ExecStart=/opt/mynet/bin/mynet utc driver-run --binary /opt/mynet/bin/gnb -c /opt/mynet/conf/local/default --systemd
`
	if err := os.WriteFile(unitFile, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}

	n := rewriteGnbUnitConfRelFiles(home, []string{unitFile})
	if n != 1 {
		t.Fatalf("expected 1 updated unit, got %d", n)
	}
	gotBytes, err := os.ReadFile(unitFile)
	if err != nil {
		t.Fatal(err)
	}
	got := string(gotBytes)
	wantDir := gnbConfPath(home)
	if !strings.Contains(got, `ExecStartPre=/bin/sh -c "test -f `+wantDir+`/node.conf"`) {
		t.Fatalf("ExecStartPre not realigned to %s:\n%s", wantDir, got)
	}
	if !strings.Contains(got, `-c `+wantDir+` --systemd`) {
		t.Fatalf("ExecStart -c not realigned to %s:\n%s", wantDir, got)
	}
}

func TestMynetGnbUnitStartLimitInUnitSection(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("units", "mynet_gnb.service"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(body)
	unitIdx := strings.Index(s, "[Unit]")
	svcIdx := strings.Index(s, "[Service]")
	limitIdx := strings.Index(s, "StartLimitIntervalSec=")
	if unitIdx < 0 || svcIdx < 0 || limitIdx < 0 {
		t.Fatalf("missing expected systemd sections/keys")
	}
	if !(unitIdx < limitIdx && limitIdx < svcIdx) {
		t.Fatalf("StartLimitIntervalSec must be in [Unit] section, not [Service]")
	}
}
