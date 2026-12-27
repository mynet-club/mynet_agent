package upgrade

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/utils"
)

// Opt-in Linux lab. The directory contains bin/{mynet,mynetd,mynet-updater},
// legacy/, mynet_gnb_integration/, four/ and scripts/test-gnb-nat.py.
// Run as root under unshare -n. Never use installed services or release keys.
func TestSignedGNBLinuxLab(t *testing.T) {
	lab := os.Getenv("MYNET_GNB_PACKAGE_LAB")
	if lab == "" {
		t.Skip("requires isolated Linux GNB builds")
	}
	self, err := os.Stat("/proc/self/ns/net")
	host, err2 := os.Stat("/proc/1/ns/net")
	if !filepath.IsAbs(lab) || os.Geteuid() != 0 || err != nil || err2 != nil || os.SameFile(self, host) {
		t.Fatal("use an absolute lab path inside a new network namespace")
	}
	t.Setenv("MYNET_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("LC_ALL", "C")
	const agentVersion = "0.5.0-rc.15"
	for _, probe := range []struct{ path, flag, prefix string }{
		{"bin/mynet", "version", agentVersion},
		{"bin/mynetd", "--version", "mynetd " + agentVersion},
		{"bin/mynet-updater", "--version", "mynet-updater " + UpdaterVersionV2},
		{"legacy/gnb", "--version", "GNB version Dev 1.6.9 "},
		{"mynet_gnb_integration/gnb", "--version", "GNB version Dev 1.7.0 "},
		{"four/gnb", "--version", "GNB version Dev 1.7.0.1 "},
	} {
		out, err := exec.Command(filepath.Join(lab, probe.path), probe.flag).CombinedOutput()
		if err != nil || !strings.HasPrefix(string(out), probe.prefix) {
			t.Fatalf("unexpected build for %s: %v", probe.path, err)
		}
	}
	target := PackageTargetV2{OS: "linux", Arch: runtime.GOARCH, Libc: "glibc"}
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pack := func(product, version, source, commit string, mixed bool) string {
		t.Helper()
		spec := defaultAgentSpecPU02(target)
		spec.Package, spec.Version, spec.GitCommit = product, version, commit
		spec.BuildID = "lab-" + source + "-" + product
		if mixed {
			spec.BuildID += "-mixed"
		}
		repo := "mynet_agent"
		spec.Requires = nil
		spec.Provides = nil
		if product == "gnb" {
			repo = "mynet_gnb"
			spec.Install.Restart = []string{"gnb"}
			proto := "1.7.0"
			if source == "legacy" {
				proto = "1.6.0"
			}
			spec.Provides = map[string]ProvidedInterfaceV2{"gnb_proto": {Version: proto, Features: []string{"p2_proxy"}}}
		} else if product == "mynet-updater" {
			spec.Install.Restart = []string{}
		}
		spec.Sources = map[string]string{repo: commit}
		payload := t.TempDir()
		if err := os.Mkdir(filepath.Join(payload, "bin"), 0755); err != nil {
			t.Fatal(err)
		}
		for _, name := range programsV2[product] {
			dir := source
			if mixed && name == "gnb_ctl" {
				dir = "legacy"
			}
			if err := os.WriteFile(filepath.Join(payload, "bin", name), read(filepath.Join(lab, dir, name)), 0755); err != nil {
				t.Fatal(err)
			}
		}
		f := filepath.Join(t.TempDir(), "package.tgz")
		if _, err := BuildSignedPackageV2(payload, f, spec, priv); err != nil {
			t.Fatal(err)
		}
		sig, err := SignFileBytes(priv, read(f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f+".sig", []byte(sig), 0600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	const agent = "f09d185363963f6e5a23838da5d5878d5403b60b"
	const beta = "feb157b5397575d8cfb28f37cf12f5b64ab21c9e"
	cli := pack("mynet-agent", agentVersion, "bin", agent, false)
	updater := pack("mynet-updater", UpdaterVersionV2, "bin", agent, false)
	legacy := pack("gnb", "1.6.9", "legacy", "9dd71bccaceb539b1ea863cdfc3fdc99bdcd8b0c", false)
	next := pack("gnb", "1.7.0-beta", "mynet_gnb_integration", beta, false)
	mixed := pack("gnb", "1.7.0-beta", "mynet_gnb_integration", beta, true)
	four := pack("gnb", "1.7.0.1", "four", "90ae65c3c9fca5707b03a56aa9117c464d073ee9", false)
	root := t.TempDir()
	t.Setenv("MYNET_INSTALL_ROOT", root)
	bin := filepath.Join(root, "current", "bin")
	checks := 0
	// Only the GNB unit is exercised. Probe the actual active suite through
	// disposable TUNs on every activation, including automatic restoration.
	control := func(action, unit string) error {
		if unit != "mynet_gnb" {
			return ErrUnitInactiveV2
		}
		if action != "start" {
			return nil
		}
		if err := utils.CheckGNBSuite(filepath.Join(bin, "gnb")); err != nil {
			return err
		}
		cmd := exec.Command("unshare", "-n", "python3", filepath.Join(lab, "scripts/test-gnb-nat.py"), bin, filepath.Join(lab, "mynet_gnb_integration"))
		out, err := cmd.CombinedOutput()
		if err != nil || bytes.Count(out, []byte("5 packets transmitted, 5 received")) != 2 {
			return fmt.Errorf("isolated TUN check failed: %v %s", err, out)
		}
		checks++
		return nil
	}
	e := ExecutorV2{
		Root: root, State: t.TempDir(), Target: target, Keys: []string{pub},
		Runtime: NewRuntimeV2WithOptions(RuntimeOptionsV2{Root: root, ManagedRoot: root, Control: control}),
	}
	apply := func(key string, files ...string) TransactionV2 {
		t.Helper()
		tx, err := e.Apply(files, nil, nil, key)
		if err != nil || tx.Phase != "COMMITTED" {
			t.Fatalf("%s: %s %v", key, tx.Phase, err)
		}
		return tx
	}
	verify := func(id, dir string, wantChecks int) {
		t.Helper()
		g, err := LoadGenerationV2(root)
		if err != nil || g.ID != id || checks != wantChecks || g.Packages["mynet-agent"].Version != agentVersion {
			t.Fatalf("generation %s, TUN checks %d: %v", g.ID, checks, err)
		}
		for _, name := range programsV2["gnb"] {
			if !bytes.Equal(read(filepath.Join(bin, name)), read(filepath.Join(lab, dir, name))) {
				t.Fatalf("wrong active %s", name)
			}
		}
		t.Logf("active %s, successful bidirectional NAT checks %d", dir, checks)
	}
	first := apply("initial", cli, updater, legacy)
	verify(first.Next, "legacy", 1)
	damaged := read(next)
	damaged[len(damaged)/2] ^= 1
	corrupt := filepath.Join(t.TempDir(), "changed.tgz")
	if err := os.WriteFile(corrupt, damaged, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(corrupt+".sig", read(next+".sig"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Apply([]string{corrupt}, nil, nil, "tampered"); err == nil || !strings.Contains(err.Error(), "签名校验失败") {
		t.Fatalf("expected signature rejection, got %v", err)
	}
	verify(first.Next, "legacy", 1)
	if tx, err := e.Apply([]string{mixed}, nil, nil, "mixed"); err == nil || tx.Phase != "ROLLED_BACK" || !strings.Contains(err.Error(), "R2") {
		t.Fatalf("mixed suite: %s %v", tx.Phase, err)
	}
	verify(first.Next, "legacy", 2)
	update := apply("upgrade", next)
	verify(update.Next, "mynet_gnb_integration", 3)
	if retry := apply("upgrade", next); retry.ID != update.ID || checks != 3 {
		t.Fatal("retry reactivated the package")
	}
	if _, err := e.Rollback(update.Next, "manual"); err != nil {
		t.Fatal(err)
	}
	verify(first.Next, "legacy", 4)
	historical := apply("historical", four)
	if _, err := e.Apply([]string{next}, nil, nil, "downgrade"); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("expected downgrade rejection, got %v", err)
	}
	verify(historical.Next, "four", 5)
}
