package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestApplyDesktopBundleFullRollbackOnAlignmentFailure(t *testing.T) {
	pubB64, privB64, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	prefixDir := filepath.Join(root, "opt", "mynet")
	binDir := filepath.Join(prefixDir, "bin")
	shareDir := filepath.Join(prefixDir, "share")
	confLocal := filepath.Join(root, "conf", "local")
	desktopApp := filepath.Join(root, "MyNet Desktop.app")

	for _, d := range []string{stateDir, binDir, shareDir, confLocal, filepath.Join(desktopApp, "Contents", "MacOS")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Seed old version files across all component groups
	oldFiles := map[string]string{
		filepath.Join(binDir, platformBinName("mynet", DefaultPlatformKey())):  "old-mynet",
		filepath.Join(binDir, platformBinName("mynetd", DefaultPlatformKey())): "old-mynetd",
		filepath.Join(binDir, platformBinName("gnb", DefaultPlatformKey())):    "old-gnb",
		filepath.Join(binDir, platformBinName("utcd", DefaultPlatformKey())):   "old-utcd",
		filepath.Join(shareDir, "tips-kb.json"):                                "old-bundled-kb",
		filepath.Join(confLocal, "tips_kb.json"):                               "old-runtime-kb",
		filepath.Join(shareDir, "release-manifest.json"):                       "old-manifest",
		filepath.Join(desktopApp, "Contents", "MacOS", "mynet-desktop"):        "old-shell",
	}
	for p, content := range oldFiles {
		if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	installerPath := filepath.Join(root, "mynet_v0.5.0-rc.13.pkg")
	installerBytes := []byte("fake-pkg-payload")
	if err := os.WriteFile(installerPath, installerBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	sig, err := SignFileBytes(privB64, installerBytes)
	if err != nil {
		t.Fatal(err)
	}

	// Case 1: Installer partially overwrites files, then VerifyAligned fails -> full rollback
	err = ApplyDesktopBundle(DesktopBundleOptions{
		StateDir:          stateDir,
		BinDir:            binDir,
		PrefixDir:         prefixDir,
		ConfLocalDir:      confLocal,
		DesktopShellPath:  desktopApp,
		FromVersion:       "v0.5.0-rc.12",
		ToVersion:         "v0.5.0-rc.13",
		InstallerPath:     installerPath,
		InstallerSHA256:   shaHex(installerBytes),
		InstallerSig:      sig,
		TrustedPublicKeys: []string{pubB64},
		RunInstaller: func(string) error {
			// Simulate half-updated state
			_ = os.WriteFile(filepath.Join(binDir, platformBinName("mynetd", DefaultPlatformKey())), []byte("new-mynetd"), 0o755)
			_ = os.WriteFile(filepath.Join(binDir, platformBinName("gnb", DefaultPlatformKey())), []byte("new-gnb"), 0o755)
			_ = os.WriteFile(filepath.Join(confLocal, "tips_kb.json"), []byte("new-kb"), 0o600)
			_ = os.WriteFile(filepath.Join(desktopApp, "Contents", "MacOS", "mynet-desktop"), []byte("new-shell"), 0o755)
			return nil
		},
		VerifyAligned: func() error {
			return errors.New("manifest_aligned=false: embedded_gui mismatch")
		},
	})
	if err == nil || !errors.Is(err, errRolledBack) {
		t.Fatalf("expected rollback error, got: %v", err)
	}

	// Verify EVERY component was restored to old state
	for p, want := range oldFiles {
		got, rerr := os.ReadFile(p)
		if rerr != nil {
			t.Fatalf("missing restored file %s: %v", p, rerr)
		}
		if string(got) != want {
			t.Fatalf("file %s not restored: got %q, want %q", p, string(got), want)
		}
	}
	if !IsBlocked(stateDir, ComponentMynet, "v0.5.0-rc.13") {
		t.Fatalf("expected failed version to be added to blocklist")
	}

	// Case 2: Successful install + alignment -> commits and clears pending
	err = ApplyDesktopBundle(DesktopBundleOptions{
		StateDir:          stateDir,
		BinDir:            binDir,
		PrefixDir:         prefixDir,
		ConfLocalDir:      confLocal,
		DesktopShellPath:  desktopApp,
		FromVersion:       "v0.5.0-rc.12",
		ToVersion:         "v0.5.0-rc.14",
		InstallerPath:     installerPath,
		InstallerSHA256:   shaHex(installerBytes),
		InstallerSig:      sig,
		TrustedPublicKeys: []string{pubB64},
		RunInstaller: func(string) error {
			return os.WriteFile(filepath.Join(binDir, platformBinName("mynetd", DefaultPlatformKey())), []byte("v14-mynetd"), 0o755)
		},
		VerifyAligned: func() error {
			return nil
		},
	})
	if err != nil {
		t.Fatalf("expected successful commit, got: %v", err)
	}
	pending, _ := LoadPending(stateDir)
	if pending != nil {
		t.Fatalf("expected pending cleared after commit")
	}
	got, _ := os.ReadFile(filepath.Join(binDir, platformBinName("mynetd", DefaultPlatformKey())))
	if string(got) != "v14-mynetd" {
		t.Fatalf("expected committed mynetd, got %q", string(got))
	}
}
