//go:build !windows

package mynet

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/mynet/upgrade"
)

// Exercise the actual installed executable, not a PATH lookup or a version
// passed by the caller. No real services, keys or package feeds are used.
func TestConfirmedUpdateHandsOffToSignedNewerUpdater(t *testing.T) {
	root := filepath.Join(t.TempDir(), "MyNet Test")
	t.Setenv("MYNET_INSTALL_ROOT", root)
	t.Setenv("MYNET_HOME", t.TempDir())
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	pub, priv, _, err := upgrade.GenerateKeyPair()
	check(err)
	saved := upgrade.TrustedReleasePublicKeys
	upgrade.TrustedReleasePublicKeys = []string{pub}
	t.Cleanup(func() { upgrade.TrustedReleasePublicKeys = saved })
	target := upgrade.HostTargetV2()
	e := upgrade.ExecutorV2{Root: root, State: t.TempDir(), Target: target, Keys: []string{pub}, Runtime: &onlineComponentsRuntime{}}
	const next = "1.2.99"
	build := func(name, version, file, body string) string {
		payload := t.TempDir()
		check(os.MkdirAll(filepath.Join(payload, "bin"), 0755))
		check(os.WriteFile(filepath.Join(payload, "bin", file), []byte(body), 0755))
		spec := upgrade.PackageBuildSpecV2{
			Package: name, Version: version, BuildID: name + "-" + version, GitCommit: strings.Repeat("a", 40), Target: target,
			Install: upgrade.InstallDirectiveV2{MinUpdaterVersion: "1.0.0", Restart: []string{}},
		}
		path := filepath.Join(t.TempDir(), "pkg.tgz")
		_, err := upgrade.BuildSignedPackageV2(payload, path, spec, priv)
		check(err)
		data, err := os.ReadFile(path)
		check(err)
		sig, err := upgrade.SignFileBytes(priv, data)
		check(err)
		check(os.WriteFile(path+".sig", []byte(sig), 0600))
		return path
	}
	body := `#!/bin/sh
if [ "$1" = "--version" ]; then
  if [ -f "$MYNET_INSTALL_ROOT/mismatch" ]; then
    echo 'mynet-updater 1.1.9'
    exit 0
  fi
  printf 'mynet-updater 1.2.99\r\nbuild: 32c8cca8\r\n'
  exit 0
fi
printf '%s\n' "$@" > "$MYNET_INSTALL_ROOT/argv"
echo '{"phase":"COMMITTED"}'
`
	tx, err := e.Apply([]string{
		build("mynet-updater", next, "mynet-updater", body),
		build("mynet-agent", "0.5.0-rc.34", "mynet", "agent"),
		build("gnb", "1.7.0-beta-rc.1", "gnb", "gnb"),
	}, nil, nil, "seed")
	check(err)
	for _, version := range []string{next, "2.0.0"} {
		got, err := newerUpdater(root, version)
		check(err)
		if got {
			t.Fatal("unexpected handoff", version)
		}
	}
	req := upgrade.ExecuteRequestV2{PlanID: strings.Repeat("a", 64), Generation: tx.Next, Key: "handoff", Channel: "beta", Package: "mynet-agent"}
	if _, err := runConfirmedUpdate("run", req); err == nil {
		t.Fatal("unconfirmed upgrade")
	}
	req.Confirmed = true
	raw, err := runConfirmedUpdate("run", req)
	check(err)
	args, err := os.ReadFile(filepath.Join(root, "argv"))
	check(err)
	want := strings.Join([]string{"run", "--plan-id", req.PlanID, "--generation", tx.Next, "--key", req.Key, "--channel", "beta", "--package", "mynet-agent", ""}, "\n")
	if string(args) != want || strings.TrimSpace(string(raw)) != `{"phase":"COMMITTED"}` {
		t.Fatalf("unexpected handoff %q %s", args, raw)
	}
	entry := filepath.Join(root, "bin", "mynet-updater")
	check(os.Remove(filepath.Join(root, "argv")))
	check(os.WriteFile(filepath.Join(root, "mismatch"), nil, 0600))
	if _, err := runConfirmedUpdate("run", req); err == nil || !strings.Contains(err.Error(), "version differs") {
		t.Fatalf("version mismatch: %v", err)
	}
	check(os.Remove(filepath.Join(root, "mismatch")))
	check(os.WriteFile(entry, []byte(body+"\n"), 0755))
	if _, err := runConfirmedUpdate("run", req); err == nil || !strings.Contains(err.Error(), "signed package") {
		t.Fatalf("tamper: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "argv")); !os.IsNotExist(err) {
		t.Fatal("ran modified updater")
	}
}
