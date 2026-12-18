package upgrade

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUpdaterUnchangedOnPreflightAbort(t *testing.T) {
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	target := PackageTargetV2{OS: "linux", Arch: "amd64", Libc: "glibc"}
	e := ExecutorV2{Root: root, State: t.TempDir(), Keys: []string{pub}, Target: target, Runtime: &preflightDelegatingRuntime{base: NewRuntimeV2(root, nil)}}
	initial, err := e.Apply(buildSignedTestBundlePU17(t, priv, target, "0.5.0-rc.14"), nil, nil, "first")
	if err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(root, "bin", "mynet-updater")
	old, err := fileSHA256Hex(entry)
	if err != nil {
		t.Fatal(err)
	}
	// Fail generation persistence after runtime preflight but before PREPARED.
	e.checkpoint = func(phase string) {
		if phase == "STAGING" {
			tx, err := StatusV2(root)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.Mkdir(filepath.Join(root, "generations", tx.Next+".json"), 0755); err != nil {
				t.Fatal(err)
			}
		}
	}
	tx, err := e.Apply([]string{buildSingleSignedPkgV2(t, priv, target, "mynet-updater", "1.1.0")}, nil, nil, "second")
	if err == nil || tx.Phase != "FAILED" {
		t.Fatal(tx, err)
	}
	if _, err = e.RecoverAtBoot(); err != nil {
		t.Fatal(err)
	}
	g, err := LoadGenerationV2(root)
	if err != nil || g.ID != initial.Next {
		t.Fatal("active changed", err)
	}
	if sum, err := fileSHA256Hex(entry); err != nil || sum != old {
		t.Fatal("failed preflight replaced stable updater while active still points to old generation")
	}
}
