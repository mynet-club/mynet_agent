//go:build !windows

package upgrade

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenWrtOwnershipBoundary(t *testing.T) {
	root := t.TempDir()
	// Fresh root has no conflict.
	if err := CheckOpenWrtOwnershipV2(root, OpenWrtOwnerOpkg); err != nil {
		t.Fatalf("empty root should allow opkg: %v", err)
	}

	writeReceipt := func(owner string) {
		raw, _ := json.Marshal(InstallReceiptV2{
			Schema:      2,
			InstallMode: "openwrt",
			Owner:       owner,
		})
		if err := os.WriteFile(filepath.Join(root, "receipt.json"), raw, 0644); err != nil {
			t.Fatal(err)
		}
	}

	writeReceipt(OpenWrtOwnerOpkg)
	if err := CheckOpenWrtOwnershipV2(root, OpenWrtOwnerOpkg); err != nil {
		t.Fatalf("same owner opkg should succeed: %v", err)
	}
	if err := CheckOpenWrtOwnershipV2(root, OpenWrtOwnerApk); err != nil {
		t.Fatalf("opkg -> apk OpenWrt OS upgrade should be allowed: %v", err)
	}
	if err := CheckOpenWrtOwnershipV2(root, OpenWrtOwnerStandaloneTgz); !errors.Is(err, ErrOpenWrtOwnershipConflictV2) {
		t.Fatalf("expected ownership conflict for opkg vs standalone-tgz, got %v", err)
	}

	writeReceipt(OpenWrtOwnerStandaloneTgz)
	if err := CheckOpenWrtOwnershipV2(root, OpenWrtOwnerOpkg); !errors.Is(err, ErrOpenWrtOwnershipConflictV2) {
		t.Fatalf("expected ownership conflict for standalone-tgz vs opkg, got %v", err)
	}
	if err := CheckOpenWrtOwnershipV2(root, OpenWrtOwnerStandaloneTgz); err != nil {
		t.Fatalf("same owner standalone-tgz should succeed: %v", err)
	}
}

func TestOpenWrtSpaceCheck(t *testing.T) {
	orig := statfsAvailableBytesV2
	t.Cleanup(func() { statfsAvailableBytesV2 = orig })

	statfsAvailableBytesV2 = func(path string) (uint64, error) {
		if path == "/tmp" {
			return 10 * 1024 * 1024, nil
		}
		return 12 * 1024 * 1024, nil
	}

	// Both sufficient.
	rep, err := CheckOpenWrtSpaceV2("/tmp", "/overlay", 4*1024*1024, 5*1024*1024)
	if err != nil {
		t.Fatalf("expected sufficient space, got %v", err)
	}
	if rep.TmpAvailBytes != 10*1024*1024 || rep.OverlayAvailBytes != 12*1024*1024 {
		t.Fatalf("unexpected report: %+v", rep)
	}

	// tmpfs tight.
	if _, err := CheckOpenWrtSpaceV2("/tmp", "/overlay", 9*1024*1024, 4*1024*1024); !errors.Is(err, ErrOpenWrtInsufficientSpaceV2) {
		t.Fatalf("expected tmpfs insufficient space error, got %v", err)
	}

	// overlay tight.
	if _, err := CheckOpenWrtSpaceV2("/tmp", "/overlay", 4*1024*1024, 11*1024*1024); !errors.Is(err, ErrOpenWrtInsufficientSpaceV2) {
		t.Fatalf("expected overlay insufficient space error, got %v", err)
	}
}

func TestOpenWrtArchAndNativePackages(t *testing.T) {
	cases := []struct {
		goarch, raw, want string
	}{
		{"mipsle", "", "mipsel"},
		{"mipsle", "mipsel_24kc", "mipsel"},
		{"mips", "mips_24kc", "mips"},
		{"arm64", "aarch64_cortex-a53", "arm64"},
		{"amd64", "x86_64", "amd64"},
		{"arm", "arm_cortex-a7_neon-vfpv4", "arm"},
		{"riscv64", "riscv64_riscv64", "riscv64"},
	}
	for _, tc := range cases {
		if got := NormalizeOpenWrtArchV2(tc.goarch, tc.raw); got != tc.want {
			t.Errorf("NormalizeOpenWrtArchV2(%q,%q)=%q want %q", tc.goarch, tc.raw, got, tc.want)
		}
	}

	if !IsOpenWrtNativePackageV2("luci-app-mynet") || !IsOpenWrtNativePackageV2("mynet") {
		t.Fatal("luci-app-mynet and meta-package mynet must be native-only")
	}
	if IsOpenWrtNativePackageV2("mynet-agent") || IsOpenWrtNativePackageV2("gnb") {
		t.Fatal("mynet-agent and gnb must be self-managed payload packages")
	}

	if s, ok := OpenWrtProcdScriptV2("mynet_gnb"); !ok || s != "/etc/init.d/mynet" {
		t.Fatalf("unexpected procd mapping for mynet_gnb: %q %v", s, ok)
	}
	if s, ok := OpenWrtProcdScriptV2("mynetd"); !ok || s != "/etc/init.d/mynetd" {
		t.Fatalf("unexpected procd mapping for mynetd: %q %v", s, ok)
	}
}

func TestOpenWrtCompactFlashPruning(t *testing.T) {
	root := t.TempDir()
	for _, g := range []string{"gen-1", "gen-2", "gen-3"} {
		if err := os.MkdirAll(filepath.Join(root, "generations", g), 0755); err != nil {
			t.Fatal(err)
		}
	}
	removed, err := PruneOpenWrtGenerationsV2(root, "gen-3", "gen-2")
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 1 || removed[0] != "gen-1" {
		t.Fatalf("expected only gen-1 pruned, got %v", removed)
	}
	if _, err := os.Stat(filepath.Join(root, "generations", "gen-2")); err != nil {
		t.Fatal("rollback generation gen-2 should be preserved")
	}
}

func TestOpenWrtRealApplyOwnershipAndSpaceGuards(t *testing.T) {
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	target := PackageTargetV2{OS: "openwrt", Arch: "arm64", Libc: "musl", SDKSeries: "24.10"}
	files := buildSignedTestBundlePU17(t, priv, target, "0.5.0-rc.15")

	t.Run("rejects_mixed_ownership_before_stopping_services", func(t *testing.T) {
		root := t.TempDir()
		if err := SaveInstallReceiptV2(root, InstallReceiptV2{
			Schema:      2,
			InstallMode: "openwrt",
			Owner:       OpenWrtOwnerOpkg,
		}); err != nil {
			t.Fatal(err)
		}
		t.Setenv("MYNET_OPENWRT_OWNER", OpenWrtOwnerStandaloneTgz)

		stopped := false
		rt := &openWrtGuardTestRuntime{onStop: func() { stopped = true }}
		e := ExecutorV2{Root: root, State: t.TempDir(), Keys: []string{pub}, Target: target, Runtime: rt}
		if _, err := e.Apply(files, nil, nil, "owrt-conflict"); !errors.Is(err, ErrOpenWrtOwnershipConflictV2) {
			t.Fatalf("expected ErrOpenWrtOwnershipConflictV2, got %v", err)
		}
		if stopped {
			t.Fatal("services must not be stopped when ownership check fails")
		}
	})

	t.Run("rejects_low_tmpfs_or_overlay_before_stopping_services", func(t *testing.T) {
		orig := statfsAvailableBytesV2
		t.Cleanup(func() { statfsAvailableBytesV2 = orig })
		statfsAvailableBytesV2 = func(string) (uint64, error) { return 512 * 1024, nil }

		root := t.TempDir()
		t.Setenv("MYNET_OPENWRT_OWNER", OpenWrtOwnerOpkg)
		stopped := false
		rt := &openWrtGuardTestRuntime{onStop: func() { stopped = true }}
		e := ExecutorV2{Root: root, State: t.TempDir(), Keys: []string{pub}, Target: target, Runtime: rt}
		if _, err := e.Apply(files, nil, nil, "owrt-lowspace"); !errors.Is(err, ErrOpenWrtInsufficientSpaceV2) {
			t.Fatalf("expected ErrOpenWrtInsufficientSpaceV2, got %v", err)
		}
		if stopped {
			t.Fatal("services must not be stopped when space check fails")
		}
	})
}

type openWrtGuardTestRuntime struct {
	onStop func()
}

func (r *openWrtGuardTestRuntime) Running([]string) ([]string, error) { return []string{"mynetd"}, nil }
func (r *openWrtGuardTestRuntime) Stop([]string) error {
	if r.onStop != nil {
		r.onStop()
	}
	return nil
}
func (r *openWrtGuardTestRuntime) StartAndCheck(GenerationV2, []string) error { return nil }
func (r *openWrtGuardTestRuntime) Preflight(GenerationV2, []string) error     { return nil }

func TestOpenWrtTgzOwnershipOnNativeHost(t *testing.T) {
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	target := PackageTargetV2{OS: "openwrt", Arch: "arm64", Libc: "musl", SDKSeries: "24.10"}
	files := buildSignedTestBundlePU17(t, priv, target, "0.5.0-rc.15")
	root := t.TempDir()
	t.Setenv("MYNET_OPENWRT_OWNER", "")
	t.Setenv("PATH", root)
	if err = os.WriteFile(filepath.Join(root, "opkg"), []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	e := ExecutorV2{Root: root, State: t.TempDir(), Keys: []string{pub}, Target: target, Runtime: &testRuntimeV2{}}
	tx, err := e.Apply(files, nil, nil, "install")
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := LoadInstallReceiptV2(root)
	if err != nil || receipt.Owner != OpenWrtOwnerStandaloneTgz || receipt.Generation != tx.Next {
		t.Fatalf("standalone receipt missing: %+v %v", receipt, err)
	}
	if !errors.Is(CheckOpenWrtOwnershipV2(root, OpenWrtOwnerOpkg), ErrOpenWrtOwnershipConflictV2) {
		t.Fatal("opkg can overwrite standalone root")
	}
	e.Root = t.TempDir()
	if err = SaveInstallReceiptV2(e.Root, InstallReceiptV2{Owner: OpenWrtOwnerOpkg}); err != nil {
		t.Fatal(err)
	}
	if _, err = e.Apply(files, nil, nil, "mixed"); !errors.Is(err, ErrOpenWrtOwnershipConflictV2) {
		t.Fatalf("standalone install accepted over native owner: %v", err)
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
	repeat, err := e.ApplyNativeBundle(v2Files, "owrt-apk-repack", NativeApplyOptionsV2{
		Owner: OpenWrtOwnerApk, InstallMode: "openwrt", NativeVersion: "0.5.0-rc.15",
	})
	if err != nil || repeat.Phase != "COMMITTED" || repeat.Next != tx2.Next {
		t.Fatalf("identical repack: %+v, %v", repeat, err)
	}
	if _, err := e.Recover(); err != nil {
		t.Fatal(err)
	}
	if prev, err := os.ReadFile(filepath.Join(root, "previous")); err != nil || string(prev) != tx1.Next {
		t.Fatalf("lost previous generation: %s %v", prev, err)
	}
}
