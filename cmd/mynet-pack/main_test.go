package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/mynet/upgrade"
)

func TestPackCandidateAndArchiveSignature(t *testing.T) {
	dir := t.TempDir()
	payload := filepath.Join(dir, "payload")
	out := filepath.Join(dir, "output")
	for _, name := range []string{"utcd", "utc-edge"} {
		path := filepath.Join(payload, "bin", name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	pub, seed, _, err := upgrade.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "test-key")
	if err := os.WriteFile(key, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	spec := upgrade.PackageBuildSpecV2{Package: "utc-client", Version: "2.0.0", BuildID: "test-build", GitCommit: strings.Repeat("a", 40),
		Target: upgrade.PackageTargetV2{OS: "darwin", Arch: "arm64", Libc: "darwin"}}
	if err := pack(spec, payload, out, "beta", key, "", "", "", false); err != nil {
		t.Fatal(err)
	}
	read := func(name string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	raw := read("pkg.tgz")
	if err := upgrade.VerifyFileBytesSignature(string(read("pkg.tgz.sig")), raw, []string{pub}); err != nil {
		t.Fatal(err)
	}
	manifest := read("MANIFEST.json")
	if err := upgrade.VerifyRawSignatureV2(upgrade.DomainPackageManifestV2, manifest, string(read("MANIFEST.json.sig")), []string{pub}); err != nil {
		t.Fatal(err)
	}
	var got candidate
	if err := json.Unmarshal(read("candidate.json"), &got); err != nil {
		t.Fatal(err)
	}
	if got.SHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) ||
		got.ManifestSHA256 != fmt.Sprintf("%x", sha256.Sum256(manifest)) ||
		got.URL != "/d/utc-client/builds/test-build/pkg.tgz" || got.UnpackedSize <= int64(len(manifest)) {
		t.Fatal(got)
	}
	if err := pack(spec, payload, out, "beta", key, "", "", "", false); err == nil {
		t.Fatal("existing artifact directory was accepted")
	}
}

func TestGNBRejectsMixedBuildBeforeSigning(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	programs := []string{"gnb", "gnb_ctl", "gnb_es", "gnb_crypto"}
	var proof strings.Builder
	for _, name := range programs {
		payload := []byte(name + " Features: proxy")
		if err := os.WriteFile(filepath.Join(bin, name), payload, 0o755); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&proof, "%x  %s\n", sha256.Sum256(payload), name)
	}
	sums := filepath.Join(dir, "SHA256SUMS")
	if err := os.WriteFile(sums, []byte(proof.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyGNBBuild(dir, sums, "", programs, ""); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "gnb_ctl"), []byte("other build"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := verifyGNBBuild(dir, sums, "", programs, ""); err == nil {
		t.Fatal("GNB from a different build was accepted")
	}
}

func TestPackNativeDesktopAndLuCIIdentity(t *testing.T) {
	dir := t.TempDir()
	pub, seed, _, err := upgrade.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "test-key")
	if err := os.WriteFile(key, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Darwin .app bundle with Mach-O header and Info.plist
	appDir := filepath.Join(dir, "MyNet Desktop.app")
	if err := os.MkdirAll(filepath.Join(appDir, "Contents", "MacOS"), 0o755); err != nil {
		t.Fatal(err)
	}
	macho := []byte{0xcf, 0xfa, 0xed, 0xfe, 0x00, 0x00, 0x00, 0x00}
	if err := os.WriteFile(filepath.Join(appDir, "Contents", "MacOS", "mynet-desktop"), macho, 0o755); err != nil {
		t.Fatal(err)
	}
	plist := `<plist><dict><key>CFBundleShortVersionString</key><string>0.5.0-rc.15</string></dict></plist>`
	if err := os.WriteFile(filepath.Join(appDir, "Contents", "Info.plist"), []byte(plist), 0o644); err != nil {
		t.Fatal(err)
	}

	outMac := filepath.Join(dir, "out-desktop-mac")
	macSpec := upgrade.PackageBuildSpecV2{
		Package: "mynet-desktop", Version: "0.5.0-rc.15", BuildID: "test-desktop-darwin",
		GitCommit: strings.Repeat("b", 40),
		Target:    upgrade.PackageTargetV2{OS: "darwin", Arch: "arm64", Libc: "darwin"},
	}
	if err := pack(macSpec, "", outMac, "beta", key, "", "", appDir, false); err != nil {
		t.Fatal(err)
	}
	manifestBytes, err := os.ReadFile(filepath.Join(outMac, "MANIFEST.json"))
	if err != nil {
		t.Fatal(err)
	}
	sigBytes, err := os.ReadFile(filepath.Join(outMac, "MANIFEST.json.sig"))
	if err != nil {
		t.Fatal(err)
	}
	if err := upgrade.VerifyRawSignatureV2(upgrade.DomainPackageManifestV2, manifestBytes, string(sigBytes), []string{pub}); err != nil {
		t.Fatal(err)
	}
	var m upgrade.PackageManifestV2
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Files) != 1 || m.Files["meta/shell-identity.json"] == "" {
		t.Fatalf("expected only meta/shell-identity.json, got %+v", m.Files)
	}

	// Reject mismatched Info.plist version
	badSpec := macSpec
	badSpec.Version = "0.5.0-rc.16"
	if err := pack(badSpec, "", filepath.Join(dir, "out-bad"), "beta", key, "", "", appDir, false); err == nil {
		t.Fatal("mismatched Info.plist version was accepted")
	}

	// 2. Windows PE desktop executable
	winExe := filepath.Join(dir, "mynet-desktop.exe")
	if err := os.WriteFile(winExe, []byte("MZ\x90\x00test-pe"), 0o755); err != nil {
		t.Fatal(err)
	}
	outWin := filepath.Join(dir, "out-desktop-win")
	winSpec := upgrade.PackageBuildSpecV2{
		Package: "mynet-desktop", Version: "0.5.0-rc.15", BuildID: "test-desktop-win",
		GitCommit: strings.Repeat("b", 40),
		Target:    upgrade.PackageTargetV2{OS: "windows", Arch: "amd64", Libc: "msvc"},
	}
	if err := pack(winSpec, "", outWin, "beta", key, "", "", winExe, false); err != nil {
		t.Fatal(err)
	}

	// 3. OpenWrt luci-app-mynet .ipk attestation
	ipk := filepath.Join(dir, "luci-app-mynet_2.2.0-155_all.ipk")
	if err := os.WriteFile(ipk, []byte("fake-ipk-payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	outLuci := filepath.Join(dir, "out-luci")
	luciSpec := upgrade.PackageBuildSpecV2{
		Package: "luci-app-mynet", Version: "2.2.0", BuildID: "test-luci-2305",
		GitCommit: strings.Repeat("c", 40),
		Target:    upgrade.PackageTargetV2{OS: "openwrt", Arch: "amd64", Libc: "musl", SDKSeries: "23.05"},
	}
	if err := pack(luciSpec, "", outLuci, "beta", key, "", "", ipk, false); err != nil {
		t.Fatal(err)
	}
}

func TestModularProbeMarkers(t *testing.T) {
	parts := []string{"Features:\x00", " probe-v1 probe-v2\x00", " proxy\x00", "/proxy.conf", "/probe.enabled"}
	for omit := -1; omit < len(parts); omit++ {
		var data string
		for i, part := range parts {
			if i != omit {
				data += part
			}
		}
		if hasModularProbe([]byte(data)) != (omit == -1) {
			t.Fatalf("omitted %d", omit)
		}
	}
}

func TestManagedGNBReleaseIdentity(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	const markers = "Features:\x00 probe-v1 probe-v2\x00 proxy\x00/proxy.conf\x00/probe.enabled\x00"
	for _, tc := range []struct {
		name, binaryVersion, wantVersion, features string
		ok                                         bool
	}{
		{"historical binary inspection only", "1.7.0.1", "1.7.0.1", markers, true},
		{"beta", "1.7.0", "1.7.0", markers, true},
		{"rc5 candidate", "1.7.0-beta-rc.5", "1.7.0-beta-rc.5", markers, true},
		{"rc4 relabelled rc5", "1.7.0-beta-rc.4", "1.7.0-beta-rc.5", markers, false},
		{"rc4 candidate", "1.7.0-beta-rc.4", "1.7.0-beta-rc.4", markers, true},
		{"rc3 relabelled rc4", "1.7.0-beta-rc.3", "1.7.0-beta-rc.4", markers, false},
		{"rc3 candidate", "1.7.0-beta-rc.3", "1.7.0-beta-rc.3", markers, true},
		{"rc2 relabelled rc3", "1.7.0-beta-rc.2", "1.7.0-beta-rc.3", markers, false},
		{"LAN candidate", "1.7.0-beta-rc.2", "1.7.0-beta-rc.2", markers, true},
		{"wrong LAN candidate", "1.7.0-beta-rc.1", "1.7.0-beta-rc.2", markers, false},
		{"integrated beta", "1.7.0-beta-rc.1", "1.7.0-beta-rc.1", markers, true},
		{"legacy banner on new beta", "1.7.0", "1.7.0-beta-rc.1", markers, false},
		{"incorrect beta revision", "1.7.1", "1.7.0-beta-rc.1", markers, false},
		{"relabelled beta", "1.7.0", "1.7.0.1", markers, false},
		{"stable without Probe", "1.7.0.1", "1.7.0.1", "Features: proxy", false},
		{"beta without Probe", "1.7.0", "1.7.0", "Features: proxy", false},
		{"standalone", "1.7.0.1", "1.7.0.1", strings.ReplaceAll(markers, "/probe.enabled", ""), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			label := "Dev " + tc.binaryVersion
			if tc.binaryVersion == "1.7.0-beta-rc.1" || tc.binaryVersion == "1.7.0-beta-rc.2" || tc.binaryVersion == "1.7.0-beta-rc.3" || tc.binaryVersion == "1.7.0-beta-rc.4" || tc.binaryVersion == "1.7.0-beta-rc.5" {
				label = tc.binaryVersion
			}
			data := []byte(tc.features + "GNB version " + label + "  protocol version 1.7.0\x00")
			if err := os.WriteFile(filepath.Join(dir, "bin", "gnb"), data, 0o755); err != nil {
				t.Fatal(err)
			}
			sums := filepath.Join(dir, "SHA256SUMS")
			if err := os.WriteFile(sums, []byte(fmt.Sprintf("%x  gnb\n", sha256.Sum256(data))), 0o600); err != nil {
				t.Fatal(err)
			}
			err := verifyGNBBuild(dir, sums, "", []string{"gnb"}, tc.wantVersion)
			if (err == nil) != tc.ok {
				t.Fatalf("wanted success=%t, got %v", tc.ok, err)
			}
		})
	}
}

func TestGNB17ApprovedChannels(t *testing.T) {
	for _, tc := range []struct {
		version, channel string
		ok               bool
	}{
		{"1.7.0-beta", "beta", true},
		{"1.7.0.1", "stable", false},
		{"1.7.0-beta", "stable", false},
		{"1.7.0.1", "beta", false},
		{"1.7.0", "stable", false},
		{"1.7.0-beta-rc.1", "beta", true},
		{"1.7.0-beta-rc.2", "beta", true},
		{"1.7.0-beta-rc.2", "stable", false},
		{"1.7.0-beta-rc.2", "dev", false},
		{"1.7.0-beta-rc.3", "beta", true},
		{"1.7.0-beta-rc.3", "stable", false},
		{"1.7.0-beta-rc.3", "dev", false},
		{"1.7.0-beta-rc.4", "beta", true},
		{"1.7.0-beta-rc.4", "stable", false},
		{"1.7.0-beta-rc.4", "dev", false},
		{"1.7.0-beta-rc.5", "beta", true},
		{"1.7.0-beta-rc.5", "stable", false},
		{"1.7.0-beta-rc.5", "dev", false},
		{"1.7.0-beta-rc.6", "beta", false},
		{"1.7.1-beta", "beta", false},
		{"1.7.0-beta-rc.1", "stable", false},
		{"1.7.0-beta-rc.1", "dev", false},
		{"1.7.0.1-beta", "beta", false},
		{"1.7.2-beta", "beta", false},
		{"1.7.0", "beta", false},
		{"1.7.0.2", "stable", false},
	} {
		if err := checkGNB17Channel(tc.version, tc.channel); (err == nil) != tc.ok {
			t.Errorf("%s %s: %v", tc.version, tc.channel, err)
		}
	}
}

func TestManagedGUIRequiresFriendLANAgent(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "gui"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "gui", "index.html"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	gui := upgrade.PackageBuildSpecV2{Package: "mynet-gui", Version: "2.2.0-rc.35"}
	if err := setContract(&gui, dir, "", "", "", false); err != nil {
		t.Fatal(err)
	}
	set := map[string]upgrade.PackageManifestV2{
		"mynet-gui":   {Requires: gui.Requires},
		"mynet-agent": {Provides: map[string]upgrade.ProvidedInterfaceV2{"localapi": {Version: "1.5.0", Features: []string{"shell_update", "xfer"}}}},
	}
	if upgrade.ValidateSetV2(set) == nil {
		t.Fatal("old API capability set accepted")
	}
	set["mynet-agent"].Provides["localapi"] = upgrade.ProvidedInterfaceV2{Version: "1.5.0", Features: []string{"shell_update", "xfer", "friend_lan"}}
	if err := upgrade.ValidateSetV2(set); err != nil {
		t.Fatal(err)
	}
}
