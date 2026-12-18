package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func buildSignedTestBundlePU17(t *testing.T, priv string, target PackageTargetV2, version string) []string {
	t.Helper()
	var files []string
	pkgs := map[string][]string{
		"mynet-agent":   {"mynet", "mynetd"},
		"gnb":           {"gnb", "gnb_ctl", "gnb_es", "gnb_crypto"},
		"mynet-updater": {"mynet-updater"},
	}
	for _, name := range []string{"mynet-agent", "gnb", "mynet-updater"} {
		spec := defaultAgentSpecPU02(target)
		spec.Package = name
		spec.Version = version
		spec.BuildID = "pu17-" + name + "-" + version
		spec.Requires = map[string]map[string]any{}
		if name == "mynet-updater" {
			spec.Install.Restart = []string{}
		}
		payload := t.TempDir()
		content := map[string][]byte{}
		for _, bin := range pkgs[name] {
			content["bin/"+bin] = []byte("#!/bin/sh\necho " + bin + " " + version + "\n")
		}
		writePayloadFilesPU02(t, payload, content)
		f := filepath.Join(t.TempDir(), name+".tgz")
		if _, err := BuildSignedPackageV2(payload, f, spec, priv); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := SignFileBytes(priv, b)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f+".sig", []byte(sig), 0600); err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	return files
}

func TestLegacyLayoutMigrationSuccessAndRollback(t *testing.T) {
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	target := PackageTargetV2{OS: "linux", Arch: "amd64", Libc: "glibc"}
	pkgs := buildSignedTestBundlePU17(t, priv, target, "0.5.0-rc.15")

	t.Run("success_preserves_conf_and_var", func(t *testing.T) {
		root := t.TempDir()
		binDir := filepath.Join(root, "bin")
		confDir := filepath.Join(root, "conf", "online", "1001")
		varDir := filepath.Join(root, "var")
		for _, d := range []string{binDir, confDir, varDir} {
			if err := os.MkdirAll(d, 0755); err != nil {
				t.Fatal(err)
			}
		}
		// Seed legacy flat binaries and user identity/config data.
		if err := os.WriteFile(filepath.Join(binDir, "mynet"), []byte("LEGACY-MYNET-BIN"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "mynetd"), []byte("LEGACY-MYNETD-BIN"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "gnb"), []byte("LEGACY-GNB-BIN"), 0755); err != nil {
			t.Fatal(err)
		}
		keyPath := filepath.Join(confDir, "1001.private")
		if err := os.WriteFile(keyPath, []byte("DO-NOT-TOUCH-IDENTITY-KEY"), 0600); err != nil {
			t.Fatal(err)
		}
		dataPath := filepath.Join(varDir, "bundle.json")
		if err := os.WriteFile(dataPath, []byte(`{"preserved":true}`), 0644); err != nil {
			t.Fatal(err)
		}

		layout, err := DetectLegacyLayoutV2(root)
		if err != nil || !layout.IsLegacy || layout.HasActiveV2 || !layout.HasConfDir || !layout.HasVarDir {
			t.Fatalf("unexpected legacy detection: %+v err=%v", layout, err)
		}

		rt := NewRuntimeV2WithOptions(RuntimeOptionsV2{
			Root:          root,
			ManagedRoot:   root,
			AllowNonLinux: true,
			SkipExecProbe: true,
			Control: func(action, unit string) error {
				if action == "is-active" && (unit == "utcd" || unit == "utc-edge") {
					return ErrUnitInactiveV2
				}
				return nil
			},
			TunReady: func() bool { return true },
		})
		// Override agent status check via test runtime wrapper that runs real Preflight.
		execV2 := ExecutorV2{
			Root:   root,
			State:  t.TempDir(),
			Target: target,
			Keys:   []string{pub},
			Runtime: &preflightDelegatingRuntime{
				base:    rt,
				running: []string{"mynetd", "mynet_gnb"},
			},
		}

		tx, err := execV2.MigrateFromLegacy(pkgs, "mig-1")
		if err != nil {
			t.Fatalf("MigrateFromLegacy failed: %v", err)
		}
		if tx.Phase != "COMMITTED" {
			t.Fatalf("expected COMMITTED, got %s", tx.Phase)
		}

		// User config, identity key, and runtime data must remain intact.
		gotKey, err := os.ReadFile(keyPath)
		if err != nil || string(gotKey) != "DO-NOT-TOUCH-IDENTITY-KEY" {
			t.Fatalf("identity key modified: %q err=%v", string(gotKey), err)
		}
		gotVar, err := os.ReadFile(dataPath)
		if err != nil || string(gotVar) != `{"preserved":true}` {
			t.Fatalf("var data modified: %q err=%v", string(gotVar), err)
		}

		// Launcher scripts must now be in place and active generation must load.
		launcher, err := os.ReadFile(filepath.Join(binDir, "mynet"))
		if err != nil || !isV2LauncherScript(launcher) {
			t.Fatalf("expected v2 launcher script at bin/mynet, got %q err=%v", string(launcher), err)
		}
		gen, err := LoadGenerationV2(root)
		if err != nil || gen.ID != tx.Next {
			t.Fatalf("expected active generation %s, got %+v err=%v", tx.Next, gen, err)
		}
		receipt, err := LoadInstallReceiptV2(root)
		if err != nil || !receipt.MigratedFromLegacy || receipt.Owner != "mynet-updater" {
			t.Fatalf("unexpected receipt: %+v err=%v", receipt, err)
		}

		// Re-running migration on an already migrated v2 root must fail cleanly.
		if _, err := execV2.MigrateFromLegacy(pkgs, "mig-2"); err == nil {
			t.Fatalf("expected second migration to be rejected")
		}
	})

	t.Run("health_failure_restores_legacy_binaries_and_services", func(t *testing.T) {
		root := t.TempDir()
		binDir := filepath.Join(root, "bin")
		if err := os.MkdirAll(binDir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "mynet"), []byte("LEGACY-MYNET-BIN"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "mynetd"), []byte("LEGACY-MYNETD-BIN"), 0755); err != nil {
			t.Fatal(err)
		}

		rt := NewRuntimeV2WithOptions(RuntimeOptionsV2{
			Root:          root,
			ManagedRoot:   root,
			AllowNonLinux: true,
			SkipExecProbe: true,
		})
		delegate := &preflightDelegatingRuntime{
			base:      rt,
			running:   []string{"mynetd"},
			failStart: true,
		}
		execV2 := ExecutorV2{
			Root:    root,
			State:   t.TempDir(),
			Target:  target,
			Keys:    []string{pub},
			Runtime: delegate,
		}

		tx, err := execV2.MigrateFromLegacy(pkgs, "mig-fail")
		if err == nil {
			t.Fatalf("expected migration failure")
		}
		if tx.Phase != "ROLLED_BACK" {
			t.Fatalf("expected ROLLED_BACK, got %s", tx.Phase)
		}
		// Original flat binaries must be fully restored and active file removed.
		if _, err := os.Stat(filepath.Join(root, "active")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected active file removed after rollback, err=%v", err)
		}
		for name, want := range map[string]string{"mynet": "LEGACY-MYNET-BIN", "mynetd": "LEGACY-MYNETD-BIN"} {
			got, rerr := os.ReadFile(filepath.Join(binDir, name))
			if rerr != nil || string(got) != want {
				t.Fatalf("legacy %s not restored: got %q err=%v", name, string(got), rerr)
			}
		}
		if !slices.Equal(delegate.restartedLegacy, []string{"mynetd"}) {
			t.Fatalf("expected legacy service mynetd restarted, got %v", delegate.restartedLegacy)
		}
	})
}

type preflightDelegatingRuntime struct {
	base            RuntimeV2
	running         []string
	failStart       bool
	restartedLegacy []string
}

func (p *preflightDelegatingRuntime) Running([]string) ([]string, error) {
	return slices.Clone(p.running), nil
}
func (p *preflightDelegatingRuntime) Stop([]string) error { return nil }
func (p *preflightDelegatingRuntime) StartAndCheck(GenerationV2, []string) error {
	if p.failStart {
		return errors.New("simulated new generation health failure")
	}
	return nil
}
func (p *preflightDelegatingRuntime) Preflight(g GenerationV2, changed []string) error {
	return p.base.Preflight(g, changed)
}
func (p *preflightDelegatingRuntime) StartOnly(services []string) error {
	p.restartedLegacy = append(p.restartedLegacy, services...)
	return nil
}

func TestLegacyDetectionIgnoresV2Launcher(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nset -eu\nexport MYNET_INSTALL_ROOT='/opt/mynet'\ngen=$(cat \"$MYNET_INSTALL_ROOT/active\")\nbin=\"$MYNET_INSTALL_ROOT/generations/$gen/bin\"\nexec \"$bin/mynet\" \"$@\"\n"
	if err := os.WriteFile(filepath.Join(binDir, "mynet"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	layout, err := DetectLegacyLayoutV2(root)
	if err != nil {
		t.Fatal(err)
	}
	if layout.IsLegacy || strings.Join(layout.LegacyBins, ",") != "" {
		t.Fatalf("v2 launcher script should not be flagged as legacy: %+v", layout)
	}
}
