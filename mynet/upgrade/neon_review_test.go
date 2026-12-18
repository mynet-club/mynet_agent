package upgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestReviewMigrationCrash(t *testing.T) {
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	target := PackageTargetV2{OS: "linux", Arch: "amd64", Libc: "glibc"}
	files := buildSignedTestBundlePU17(t, priv, target, "0.5.0-rc.15")
	dir := filepath.Join(root, "bin")
	os.MkdirAll(dir, 0755)
	for _, n := range []string{"mynet", "mynetd", "gnb"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("legacy-"+n), 0755); err != nil {
			t.Fatal(err)
		}
	}
	e := ExecutorV2{Root: root, State: t.TempDir(), Keys: []string{pub}, Target: target, Runtime: &preflightDelegatingRuntime{base: NewRuntimeV2(root, nil)}}
	e.checkpoint = func(phase string) {
		if phase == "ACTIVATED" {
			panic(phase)
		}
	}
	func() {
		defer func() {
			if recover() != "ACTIVATED" {
				t.Fatal("did not reach ACTIVATED")
			}
		}()
		_, err := e.MigrateFromLegacy(files, "review")
		t.Fatal(err)
	}()
	e.checkpoint = nil
	tx, err := e.RecoverAtBoot()
	if err != nil {
		t.Fatal(err)
	}
	_, stat := os.Stat(filepath.Join(root, "active"))
	t.Logf("phase=%s activeMissing=%t", tx.Phase, os.IsNotExist(stat))
	for _, n := range []string{"mynet", "mynetd", "gnb"} {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil || string(b) != "legacy-"+n {
			t.Errorf("%s not restored", n)
		}
	}
}

func shaHexBytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestReviewMigrationCrashPointsAndDoubleRecovery(t *testing.T) {
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	target := PackageTargetV2{OS: "linux", Arch: "amd64", Libc: "glibc"}
	files := buildSignedTestBundlePU17(t, priv, target, "0.5.0-rc.15")

	cases := []struct {
		name               string
		crashAfterFirstMov bool
		crashPhase         string
		crashMidRollback   bool
	}{
		{name: "after_first_move", crashAfterFirstMov: true},
		{name: "at_health_checking", crashPhase: "HEALTH_CHECKING"},
		{name: "mid_rollback_double_crash", crashPhase: "ACTIVATED", crashMidRollback: true},
		{name: "before_commit_after_receipt", crashPhase: "BEFORE_COMMIT"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			binDir := filepath.Join(root, "bin")
			confDir := filepath.Join(root, "conf")
			varDir := filepath.Join(root, "var")
			for _, d := range []string{binDir, confDir, varDir} {
				if err := os.MkdirAll(d, 0755); err != nil {
					t.Fatal(err)
				}
			}
			wantDigest := map[string]string{}
			for _, n := range []string{"mynet", "mynetd", "gnb"} {
				payload := []byte("legacy-binary-" + n)
				wantDigest[n] = shaHexBytes(payload)
				if err := os.WriteFile(filepath.Join(binDir, n), payload, 0755); err != nil {
					t.Fatal(err)
				}
			}
			// User config & node identity must never be touched.
			if err := os.WriteFile(filepath.Join(confDir, "node.key"), []byte("secret-node-identity"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(varDir, "state.json"), []byte(`{"node_id":"1001"}`), 0644); err != nil {
				t.Fatal(err)
			}

			svcActive := map[string]bool{"mynetd": true, "mynet_gnb": true, "utcd": false, "utc-edge": false}
			var started []string
			rt := NewRuntimeV2WithOptions(RuntimeOptionsV2{
				Root:          root,
				ManagedRoot:   root,
				AllowNonLinux: true,
				SkipExecProbe: true,
				PollInterval:  time.Millisecond,
				Control: func(action, unit string) error {
					switch action {
					case "is-active":
						if svcActive[unit] {
							return nil
						}
						return ErrUnitInactiveV2
					case "stop":
						svcActive[unit] = false
						return nil
					case "start":
						svcActive[unit] = true
						started = append(started, unit)
						return nil
					}
					return nil
				},
			})

			e := ExecutorV2{
				Root:    root,
				State:   t.TempDir(),
				Keys:    []string{pub},
				Target:  target,
				Runtime: &preflightDelegatingRuntime{base: rt},
			}
			if tc.crashAfterFirstMov {
				moved := 0
				e.moveHook = func(string) {
					moved++
					if moved == 1 {
						panic("CRASH_FIRST_MOVE")
					}
				}
			}
			if tc.crashPhase != "" {
				e.checkpoint = func(phase string) {
					if phase == tc.crashPhase {
						panic("CRASH_" + tc.crashPhase)
					}
				}
			}

			func() {
				defer func() {
					if r := recover(); r == nil {
						t.Fatalf("expected simulated crash for %s", tc.name)
					}
				}()
				_, _ = e.MigrateFromLegacy(files, "key-"+tc.name)
			}()

			e.moveHook = nil
			e.checkpoint = nil

			if tc.crashMidRollback {
				restoredCount := 0
				e.restoreHook = func(string) {
					restoredCount++
					if restoredCount == 2 {
						panic("CRASH_MID_ROLLBACK")
					}
				}
				func() {
					defer func() {
						if r := recover(); r != "CRASH_MID_ROLLBACK" {
							t.Fatalf("expected CRASH_MID_ROLLBACK, got %v", r)
						}
					}()
					_, _ = e.RecoverAtBoot()
				}()
				e.restoreHook = nil
			}

			// First recovery pass (live Recover to also verify legacy services restart).
			tx1, err := e.Recover()
			if err != nil {
				t.Fatalf("first recover failed: %v", err)
			}
			if tx1.Phase != "ROLLED_BACK" {
				t.Fatalf("expected ROLLED_BACK, got %s", tx1.Phase)
			}
			// Second consecutive recovery must be idempotent and identical.
			tx2, err := e.Recover()
			if err != nil {
				t.Fatalf("second recover failed: %v", err)
			}
			if tx2.Phase != "ROLLED_BACK" || tx2.ID != tx1.ID {
				t.Fatalf("second recover diverged: %+v vs %+v", tx2, tx1)
			}

			if _, err := os.Stat(filepath.Join(root, "active")); !os.IsNotExist(err) {
				t.Fatalf("active pointer should be absent after rollback")
			}
			if _, err := os.Stat(filepath.Join(root, "receipt.json")); !os.IsNotExist(err) {
				t.Fatalf("aborted receipt.json should be removed after rollback")
			}
			for n, want := range wantDigest {
				got, err := fileSHA256Hex(filepath.Join(binDir, n))
				if err != nil || got != want {
					t.Errorf("%s digest mismatch: got=%s want=%s err=%v", n, got, want, err)
				}
			}
			if b, err := os.ReadFile(filepath.Join(confDir, "node.key")); err != nil || string(b) != "secret-node-identity" {
				t.Errorf("node.key modified or missing: %v", err)
			}
			if b, err := os.ReadFile(filepath.Join(varDir, "state.json")); err != nil || string(b) != `{"node_id":"1001"}` {
				t.Errorf("state.json modified or missing: %v", err)
			}
			// Original active services should be active again; utc-edge must remain off.
			if !svcActive["mynetd"] || !svcActive["mynet_gnb"] || svcActive["utcd"] || svcActive["utc-edge"] {
				t.Errorf("unexpected service states after rollback: %+v (started=%v)", svcActive, started)
			}
		})
	}
}

func TestReviewUpdaterSelfUpgradeAndRollback(t *testing.T) {
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	state := t.TempDir()
	target := PackageTargetV2{OS: "linux", Arch: "amd64", Libc: "glibc"}
	e := ExecutorV2{
		Root:    root,
		State:   state,
		Keys:    []string{pub},
		Target:  target,
		Runtime: &preflightDelegatingRuntime{base: NewRuntimeV2(root, nil)},
	}

	// Step 1: Initial install with rc.14-style updater 1.0.0.
	v1Files := buildSignedTestBundlePU17(t, priv, target, "0.5.0-rc.14")
	tx1, err := e.Apply(v1Files, nil, nil, "init-rc14")
	if err != nil || tx1.Phase != "COMMITTED" {
		t.Fatalf("initial install failed: tx=%+v err=%v", tx1, err)
	}
	v1UpdaterSum, err := fileSHA256Hex(filepath.Join(root, "bin", "mynet-updater"))
	if err != nil {
		t.Fatalf("missing initial updater: %v", err)
	}

	buildUpdaterPkg := func(version, buildID string) string {
		spec := defaultAgentSpecPU02(target)
		spec.Package = "mynet-updater"
		spec.Version = version
		spec.BuildID = buildID
		spec.Requires = map[string]map[string]any{}
		spec.Install.Restart = []string{}
		payload := t.TempDir()
		writePayloadFilesPU02(t, payload, map[string][]byte{
			"bin/mynet-updater": []byte("#!/bin/sh\necho mynet-updater " + version + "\n"),
		})
		f := filepath.Join(t.TempDir(), "mynet-updater-"+version+".tgz")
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
		return f
	}

	// Step 2: Upgrade mynet-updater from 1.0.0 to 1.1.0.
	updaterV2 := buildUpdaterPkg(UpdaterVersionV2, "updater-110-test")
	tx2, err := e.Apply([]string{updaterV2}, nil, nil, "upgrade-updater-110")
	if err != nil || tx2.Phase != "COMMITTED" {
		t.Fatalf("updater upgrade failed: tx=%+v err=%v", tx2, err)
	}
	v2UpdaterSum, err := fileSHA256Hex(filepath.Join(root, "bin", "mynet-updater"))
	if err != nil || v2UpdaterSum == v1UpdaterSum {
		t.Fatalf("expected root/bin/mynet-updater to be atomically updated to 1.1.0")
	}

	// Step 3: Failed upgrade of mynet-updater 1.2.0 must roll back root/bin/mynet-updater to 1.1.0.
	updaterV3 := buildUpdaterPkg("1.2.0", "updater-120-bad")
	eFail := e
	eFail.Runtime = failingStartRuntime{RuntimeV2: e.Runtime}
	tx3, err := eFail.Apply([]string{updaterV3}, nil, nil, "upgrade-updater-120-fail")
	if err == nil || tx3.Phase != "ROLLED_BACK" {
		t.Fatalf("expected rollback on failed updater 1.2.0 activation, got tx=%+v err=%v", tx3, err)
	}
	afterRollbackSum, err := fileSHA256Hex(filepath.Join(root, "bin", "mynet-updater"))
	if err != nil || afterRollbackSum != v2UpdaterSum {
		t.Fatalf("expected updater binary restored to 1.1.0 after rollback, got %s want %s", afterRollbackSum, v2UpdaterSum)
	}
}

type failingStartRuntime struct{ RuntimeV2 }

func (failingStartRuntime) StartAndCheck(g GenerationV2, _ []string) error {
	if g.Packages["mynet-updater"].Version == "1.2.0" {
		return errors.New("simulated post-start failure")
	}
	return nil
}

func TestReviewUTCAndGNBHealthCombinations(t *testing.T) {
	combos := []struct {
		name        string
		utcdOn      bool
		edgeOn      bool
		tunOK       bool
		utcCheckErr error
		wantErr     bool
		wantStarted []string
	}{
		{name: "both_off_tun_ok", utcdOn: false, edgeOn: false, tunOK: true, wantStarted: []string{"mynet_gnb"}},
		{name: "utcd_only_ok", utcdOn: true, edgeOn: false, tunOK: true, wantStarted: []string{"utcd", "mynet_gnb"}},
		{name: "both_on_ok", utcdOn: true, edgeOn: true, tunOK: true, wantStarted: []string{"utc-edge", "utcd", "mynet_gnb"}},
		{name: "tun_fail_triggers_error", utcdOn: true, edgeOn: false, tunOK: false, wantErr: true},
		{name: "utc_probe_fail_triggers_error", utcdOn: true, edgeOn: false, tunOK: true, utcCheckErr: errors.New("socket down"), wantErr: true},
	}

	for _, tc := range combos {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			active := map[string]bool{
				"mynetd":    false,
				"mynet_gnb": true,
				"utcd":      tc.utcdOn,
				"utc-edge":  tc.edgeOn,
			}
			var started []string
			rt := NewRuntimeV2WithOptions(RuntimeOptionsV2{
				Root:          root,
				ManagedRoot:   root,
				AllowNonLinux: true,
				DriverTimeout: 10 * time.Millisecond,
				UTCTimeout:    10 * time.Millisecond,
				PollInterval:  time.Millisecond,
				TunReady:      func() bool { return tc.tunOK },
				PostStartGNB:  func() error { return nil },
				CheckUTC:      func(string) error { return tc.utcCheckErr },
				Control: func(action, unit string) error {
					switch action {
					case "is-active":
						if active[unit] {
							return nil
						}
						return ErrUnitInactiveV2
					case "start":
						active[unit] = true
						started = append(started, unit)
						return nil
					case "stop":
						active[unit] = false
						return nil
					}
					return nil
				},
			})

			running, err := rt.Running([]string{"gnb", "utc-client"})
			if err != nil {
				t.Fatal(err)
			}
			err = rt.StartAndCheck(GenerationV2{ID: "g1"}, running)
			if tc.wantErr && err == nil {
				t.Fatalf("expected health check failure, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !tc.wantErr && !slices.Equal(started, tc.wantStarted) {
				t.Fatalf("started=%v want=%v", started, tc.wantStarted)
			}
			// Never accidentally enable utc-edge when it was off.
			if !tc.edgeOn && active["utc-edge"] {
				t.Fatalf("utc-edge was unexpectedly started")
			}
		})
	}
}

func TestOpenWrtNativeApplyOwnershipAndGenerationV2(t *testing.T) {
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	target := PackageTargetV2{OS: "openwrt", Arch: "amd64", Libc: "musl", SDKSeries: "24.10"}
	v1Files := buildSignedTestBundlePU17(t, priv, target, "0.5.0-rc.14")
	v2Files := buildSignedTestBundlePU17(t, priv, target, "0.5.0-rc.15")

	// 1. standalone-tgz ownership conflict must block opkg/apk native-apply before mutation.
	conflictRoot := t.TempDir()
	if err := SaveInstallReceiptV2(conflictRoot, InstallReceiptV2{
		Schema:      2,
		InstallMode: "openwrt",
		Owner:       OpenWrtOwnerStandaloneTgz,
	}); err != nil {
		t.Fatal(err)
	}
	eConflict := ExecutorV2{
		Root:    conflictRoot,
		State:   t.TempDir(),
		Keys:    []string{pub},
		Target:  target,
		Runtime: &preflightDelegatingRuntime{base: NewRuntimeV2(conflictRoot, nil)},
	}
	if _, err := eConflict.ApplyNativeBundle(v1Files, "owrt-conflict", NativeApplyOptionsV2{
		Edition:     "mynet-openwrt",
		InstallMode: "openwrt",
		Owner:       OpenWrtOwnerOpkg,
	}); !errors.Is(err, ErrOpenWrtOwnershipConflictV2) {
		t.Fatalf("expected ErrOpenWrtOwnershipConflictV2, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(conflictRoot, "active")); !os.IsNotExist(err) {
		t.Fatalf("conflict should not create active generation")
	}

	// 2. Clean opkg native-apply initializes active generation + current link + opkg receipt.
	root := t.TempDir()
	e := ExecutorV2{
		Root:    root,
		State:   t.TempDir(),
		Keys:    []string{pub},
		Target:  target,
		Runtime: &preflightDelegatingRuntime{base: NewRuntimeV2(root, nil)},
	}
	tx1, err := e.ApplyNativeBundle(v1Files, "owrt-opkg-1", NativeApplyOptionsV2{
		Edition:       "mynet-openwrt",
		InstallMode:   "openwrt",
		Owner:         OpenWrtOwnerOpkg,
		NativeVersion: "0.5.0-rc.14",
	})
	if err != nil || tx1.Phase != "COMMITTED" {
		t.Fatalf("opkg native-apply failed: tx=%+v err=%v", tx1, err)
	}
	rec1, err := LoadInstallReceiptV2(root)
	if err != nil || rec1.Owner != OpenWrtOwnerOpkg || rec1.InstallMode != "openwrt" {
		t.Fatalf("unexpected opkg receipt: %+v err=%v", rec1, err)
	}

	// 3. Upgrade from opkg to apk (OpenWrt 24.10 -> 25.12) succeeds and updates owner to apk.
	tx2, err := e.ApplyNativeBundle(v2Files, "owrt-apk-2", NativeApplyOptionsV2{
		Edition:       "mynet-openwrt",
		InstallMode:   "openwrt",
		Owner:         OpenWrtOwnerApk,
		NativeVersion: "0.5.0-rc.15",
	})
	if err != nil || tx2.Phase != "COMMITTED" {
		t.Fatalf("apk upgrade native-apply failed: tx=%+v err=%v", tx2, err)
	}
	rec2, err := LoadInstallReceiptV2(root)
	if err != nil || rec2.Owner != OpenWrtOwnerApk || rec2.NativeVersion != "0.5.0-rc.15" {
		t.Fatalf("unexpected apk receipt: %+v err=%v", rec2, err)
	}
}
