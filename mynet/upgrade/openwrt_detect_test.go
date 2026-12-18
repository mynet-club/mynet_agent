package upgrade

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenWrtMultiSourceSeriesAndABIDetection(t *testing.T) {
	origRelease := openWrtReleasePath
	origOSRelease := openWrtOSReleasePath
	origOpkgFeeds := openWrtOpkgFeedsPath
	origApkRepos := openWrtApkReposPaths
	t.Cleanup(func() {
		openWrtReleasePath = origRelease
		openWrtOSReleasePath = origOSRelease
		openWrtOpkgFeedsPath = origOpkgFeeds
		openWrtApkReposPaths = origApkRepos
	})

	setup := func(t *testing.T, owrtRel, osRel, opkgFeeds, apkRepos string) {
		t.Helper()
		dir := t.TempDir()
		openWrtReleasePath = filepath.Join(dir, "openwrt_release")
		openWrtOSReleasePath = filepath.Join(dir, "os-release")
		openWrtOpkgFeedsPath = filepath.Join(dir, "distfeeds.conf")
		openWrtApkReposPaths = []string{filepath.Join(dir, "repositories")}
		if owrtRel != "" {
			if err := os.WriteFile(openWrtReleasePath, []byte(owrtRel), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if osRel != "" {
			if err := os.WriteFile(openWrtOSReleasePath, []byte(osRel), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if opkgFeeds != "" {
			if err := os.WriteFile(openWrtOpkgFeedsPath, []byte(opkgFeeds), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if apkRepos != "" {
			if err := os.WriteFile(openWrtApkReposPaths[0], []byte(apkRepos), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	t.Run("official_openwrt_24_10_8", func(t *testing.T) {
		t.Setenv("MYNET_OPENWRT_SERIES", "")
		t.Setenv("MYNET_OPENWRT_ABI", "")
		setup(t,
			"DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='24.10.8'\nDISTRIB_TARGET='armsr/armv8'\nDISTRIB_ARCH='aarch64_generic'\n",
			"VERSION_ID=\"24.10.8\"\n",
			"", "",
		)
		if got := HostOpenWrtSeries(); got != "24.10" {
			t.Fatalf("HostOpenWrtSeries() = %q, want 24.10", got)
		}
		if got := HostOpenWrtABI(); got != "aarch64_generic" {
			t.Fatalf("HostOpenWrtABI() = %q, want aarch64_generic", got)
		}
	})

	t.Run("immortalwrt_24_10_via_os_release", func(t *testing.T) {
		t.Setenv("MYNET_OPENWRT_SERIES", "")
		setup(t,
			"DISTRIB_ID='ImmortalWrt'\nDISTRIB_RELEASE='SNAPSHOT'\nDISTRIB_ARCH='aarch64_cortex-a53'\n",
			"NAME=\"ImmortalWrt\"\nVERSION_ID=\"24.10.1\"\n",
			"", "",
		)
		if got := HostOpenWrtSeries(); got != "24.10" {
			t.Fatalf("HostOpenWrtSeries() = %q, want 24.10", got)
		}
		if got := HostOpenWrtABI(); got != "aarch64_cortex-a53" {
			t.Fatalf("HostOpenWrtABI() = %q, want aarch64_cortex-a53", got)
		}
	})

	t.Run("third_party_snapshot_with_consistent_24_10_opkg_feeds", func(t *testing.T) {
		t.Setenv("MYNET_OPENWRT_SERIES", "")
		setup(t,
			"DISTRIB_ID='ThirdPartyWrt'\nDISTRIB_RELEASE='SNAPSHOT'\nDISTRIB_TARGET='qualcommax/ipq60xx'\nDISTRIB_ARCH='aarch64_cortex-a53'\n",
			"NAME=\"ThirdPartyWrt\"\nVERSION_ID=\"snapshot\"\n",
			"# comment /releases/23.05.6/ should be ignored\n"+
				"src/gz openwrt_base mirror.local/releases/24.10.0/packages/aarch64_cortex-a53/base\n"+
				"src/gz openwrt_luci mirror.local/releases/24.10.0/packages/aarch64_cortex-a53/luci\n",
			"",
		)
		if got := HostOpenWrtSeries(); got != "24.10" {
			t.Fatalf("HostOpenWrtSeries() = %q, want 24.10", got)
		}
		if got := HostOpenWrtABI(); got != "aarch64_cortex-a53" {
			t.Fatalf("HostOpenWrtABI() = %q, want aarch64_cortex-a53", got)
		}
	})

	t.Run("apk_repositories_25_12", func(t *testing.T) {
		t.Setenv("MYNET_OPENWRT_SERIES", "")
		setup(t,
			"DISTRIB_ID='CustomWrt'\nDISTRIB_RELEASE='SNAPSHOT'\nDISTRIB_ARCH='aarch64_cortex-a72'\n",
			"VERSION_ID=\"SNAPSHOT\"\n",
			"",
			"mirror.local/releases/25.12.6/packages/aarch64_cortex-a72/base/packages.adb\n"+
				"mirror.local/releases/25.12.6/targets/bcm27xx/bcm2711/packages/packages.adb\n",
		)
		if got := HostOpenWrtSeries(); got != "25.12" {
			t.Fatalf("HostOpenWrtSeries() = %q, want 25.12", got)
		}
	})

	t.Run("conflicting_feeds_fail_closed_to_unknown", func(t *testing.T) {
		t.Setenv("MYNET_OPENWRT_SERIES", "")
		setup(t,
			"DISTRIB_ID='CustomWrt'\nDISTRIB_RELEASE='SNAPSHOT'\n",
			"VERSION_ID=\"SNAPSHOT\"\n",
			"src/gz base mirror.local/releases/23.05.6/packages/aarch64_generic/base\n"+
				"src/gz luci mirror.local/releases/24.10.0/packages/aarch64_generic/luci\n",
			"",
		)
		if got := HostOpenWrtSeries(); got != "" {
			t.Fatalf("conflicting feeds must fail closed, got %q", got)
		}
	})

	t.Run("pure_snapshot_never_defaults_to_24_10", func(t *testing.T) {
		t.Setenv("MYNET_OPENWRT_SERIES", "")
		setup(t,
			"DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='SNAPSHOT'\nDISTRIB_ARCH='aarch64_generic'\n",
			"VERSION_ID=\"SNAPSHOT\"\n",
			"src/gz openwrt_base mirror.local/snapshots/packages/aarch64_generic/base\n",
			"",
		)
		if got := HostOpenWrtSeries(); got != "" {
			t.Fatalf("pure SNAPSHOT must return empty string, got %q", got)
		}
	})

	t.Run("explicit_env_override_for_unknown_snapshot", func(t *testing.T) {
		t.Setenv("MYNET_OPENWRT_SERIES", "24.10.8")
		t.Setenv("MYNET_OPENWRT_ABI", "aarch64_cortex-a53")
		setup(t, "DISTRIB_RELEASE='SNAPSHOT'\n", "", "", "")
		if got := HostOpenWrtSeries(); got != "24.10" {
			t.Fatalf("MYNET_OPENWRT_SERIES override = %q, want 24.10", got)
		}
		if got := HostOpenWrtABI(); got != "aarch64_cortex-a53" {
			t.Fatalf("MYNET_OPENWRT_ABI override = %q, want aarch64_cortex-a53", got)
		}
	})
}

func TestMatchPackageTargetV2OpenWrtMultiABI(t *testing.T) {
	hostA53 := PackageTargetV2{OS: "openwrt", Arch: "arm64", Libc: "musl", SDKSeries: "24.10", ABI: "aarch64_cortex-a53"}
	hostGen := PackageTargetV2{OS: "openwrt", Arch: "arm64", Libc: "musl", SDKSeries: "24.10", ABI: "aarch64_generic"}
	hostX64 := PackageTargetV2{OS: "openwrt", Arch: "amd64", Libc: "musl", SDKSeries: "24.10"}

	// ABI 无关的 arm64 Go/musl 二进制包可同时匹配 aarch64_cortex-a53 与 aarch64_generic
	sharedArm64Pkg := PackageTargetV2{OS: "openwrt", Arch: "arm64", Libc: "musl", SDKSeries: "24.10"}
	if err := MatchPackageTargetV2(sharedArm64Pkg, hostA53); err != nil {
		t.Fatalf("shared arm64 pkg should match cortex-a53 host: %v", err)
	}
	if err := MatchPackageTargetV2(sharedArm64Pkg, hostGen); err != nil {
		t.Fatalf("shared arm64 pkg should match generic host: %v", err)
	}

	// 具体 ABI 包仅匹配对应宿主，拒绝跨 ABI 误装
	a53Pkg := PackageTargetV2{OS: "openwrt", Arch: "arm64", Libc: "musl", SDKSeries: "24.10", ABI: "aarch64_cortex-a53"}
	if err := MatchPackageTargetV2(a53Pkg, hostA53); err != nil {
		t.Fatalf("a53 pkg should match a53 host: %v", err)
	}
	if err := MatchPackageTargetV2(a53Pkg, hostGen); err == nil {
		t.Fatalf("a53 pkg must not match aarch64_generic host")
	}

	// RC.15 amd64 无 abi 兼容保持不变
	rc15X64Pkg := PackageTargetV2{OS: "openwrt", Arch: "amd64", Libc: "musl", SDKSeries: "24.10"}
	if err := MatchPackageTargetV2(rc15X64Pkg, hostX64); err != nil {
		t.Fatalf("rc15 amd64 pkg should remain compatible: %v", err)
	}
}
