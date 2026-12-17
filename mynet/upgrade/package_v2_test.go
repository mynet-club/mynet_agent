package upgrade

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

const testCommit40PU02 = "258ecadae100586d55e58160d67e2902aa720556"

func writePayloadFilesPU02(t *testing.T, root string, files map[string][]byte) {
	t.Helper()
	for rel, data := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, data, 0o644); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}
}

func defaultAgentSpecPU02(target PackageTargetV2) PackageBuildSpecV2 {
	return PackageBuildSpecV2{
		Package:   "mynet-agent",
		Version:   "0.5.0-rc.14",
		BuildID:   "gh-20261218-1-linux-amd64",
		GitCommit: testCommit40PU02,
		Target:    target,
		Provides: map[string]ProvidedInterfaceV2{
			"localapi": {
				Version:  "1.3.0",
				Features: []string{"upgrade_plan", "upgrade_transaction"},
			},
		},
		Requires: map[string]map[string]any{
			"gnb": {
				"gnb_proto": map[string]any{
					"range":    ">=1.6.0,<2.0.0",
					"features": []string{"p2_proxy"},
				},
			},
		},
		Install: InstallDirectiveV2{
			Restart:           []string{"mynetd"},
			MinUpdaterVersion: "1.0.0",
			RebootRequired:    false,
		},
		Sources: map[string]string{
			"mynet_agent": testCommit40PU02,
		},
	}
}

type rawTarEntryPU02 struct {
	name     string
	typeflag byte
	mode     int64
	body     []byte
	linkname string
}

func writeCustomTarGzPU02(t *testing.T, dest string, entries []rawTarEntryPU02) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		mode := e.mode
		if mode == 0 {
			if tf == tar.TypeDir {
				mode = 0o755
			} else {
				mode = 0o644
			}
		}
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: tf,
			Mode:     mode,
			Linkname: e.linkname,
		}
		if tf == tar.TypeReg || tf == tar.TypeRegA {
			hdr.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar write header %s: %v", e.name, err)
		}
		if (tf == tar.TypeReg || tf == tar.TypeRegA) && len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatalf("tar write body %s: %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	if err := os.WriteFile(dest, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("write archive %s: %v", dest, err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(sum[:])
}

type rawZipEntryPU02 struct {
	name string
	mode os.FileMode
	body []byte
}

func writeCustomZipPU02(t *testing.T, dest string, entries []rawZipEntryPU02) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		hdr := &zip.FileHeader{
			Name:   e.name,
			Method: zip.Deflate,
		}
		mode := e.mode
		if mode == 0 {
			mode = 0o644
		}
		hdr.SetMode(mode)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("zip create %s: %v", e.name, err)
		}
		if len(e.body) > 0 {
			if _, err := w.Write(e.body); err != nil {
				t.Fatalf("zip write %s: %v", e.name, err)
			}
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	if err := os.WriteFile(dest, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("write zip %s: %v", dest, err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(sum[:])
}

func snapshotDirTreePU02(t *testing.T, root string) (string, int) {
	t.Helper()
	var lines []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		if info.IsDir() {
			lines = append(lines, fmt.Sprintf("D|%s|%o", relSlash, info.Mode().Perm()))
			return nil
		}
		sum, err := sha256File(path)
		if err != nil {
			return err
		}
		lines = append(lines, fmt.Sprintf("F|%s|%o|%d|%s", relSlash, info.Mode().Perm(), info.Size(), sum))
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", root, err)
	}
	sort.Strings(lines)
	h := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(h[:]), len(lines)
}

func assertStagingRootEmptyPU02(t *testing.T, stagingRoot string) {
	t.Helper()
	entries, err := os.ReadDir(stagingRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return
		}
		t.Fatalf("readdir stagingRoot %s: %v", stagingRoot, err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("暂存目录失败后未清理干净，残留条目: %v", names)
	}
}

func TestPU02SharedCTLFixturesAndTrustRootIsolation(t *testing.T) {
	// 确认测试环境变量显式生效（避免静默退回内置样本）
	envDir := strings.TrimSpace(os.Getenv("MYNET_PU01_FIXTURES"))
	dir := findPU01FixturesDir(t)
	if envDir != "" && dir != envDir {
		t.Fatalf("MYNET_PU01_FIXTURES=%q 未被实际加载（解析到 %q）", envDir, dir)
	}
	if dir == "" {
		t.Log("未挂载 CTL 共享样本目录，仅检查正式信任根非空")
		if len(TrustedReleasePublicKeys) == 0 {
			t.Fatal("TrustedReleasePublicKeys 不应为空")
		}
		return
	}
	t.Logf("已实际加载 CTL 共享样本目录: %s", dir)

	svRaw, err := os.ReadFile(filepath.Join(dir, "signing-vectors.json"))
	if err != nil {
		t.Fatalf("读取 signing-vectors.json 失败: %v", err)
	}
	var sv struct {
		TestPublicKeyB64 string `json:"test_public_key_b64"`
		TestKeyID        string `json:"test_key_id"`
	}
	if err := json.Unmarshal(svRaw, &sv); err != nil {
		t.Fatalf("解析 signing-vectors.json 失败: %v", err)
	}

	// 硬约束：测试公钥绝不得进入正式信任根 TrustedReleasePublicKeys
	for _, prodPub := range TrustedReleasePublicKeys {
		if strings.TrimSpace(prodPub) == strings.TrimSpace(sv.TestPublicKeyB64) {
			t.Fatalf("测试公钥 %s 不得加入正式信任根 TrustedReleasePublicKeys", sv.TestKeyID)
		}
	}

	// 验证 CTL 正例 MANIFEST.json 通过 PU02 全部目标/来源/安装校验，且原始字节验签仅在正确域通过
	for _, name := range []string{"package-manifest-agent.json", "package-manifest-gui.json"} {
		raw, err := os.ReadFile(filepath.Join(dir, "valid", name))
		if err != nil {
			t.Fatalf("读 %s: %v", name, err)
		}
		sigBytes, err := os.ReadFile(filepath.Join(dir, "valid", name+".sig"))
		if err != nil {
			t.Fatalf("读 %s.sig: %v", name, err)
		}
		sig := strings.TrimSpace(string(sigBytes))

		if err := VerifyRawSignatureV2(DomainPackageManifestV2, raw, sig, []string{sv.TestPublicKeyB64}); err != nil {
			t.Errorf("%s: 合法 v2 清单验签失败: %v", name, err)
		}
		// 正式信任根不得接受测试签名
		if err := VerifyRawSignatureV2(DomainPackageManifestV2, raw, sig, TrustedReleasePublicKeys); err == nil {
			t.Errorf("%s: 正式信任根不应通过测试公钥签名", name)
		}
		// 域隔离：同一签名在其他域必须失败
		for _, wrongDomain := range []string{DomainPackageIndexV2, DomainBundleManifestV2, FileSignDomain} {
			if err := VerifyRawSignatureV2(wrongDomain, raw, sig, []string{sv.TestPublicKeyB64}); err == nil {
				t.Errorf("%s: 签名不应在错误域 %q 通过", name, wrongDomain)
			}
		}

		m, err := ValidatePackageManifestV2Raw(raw)
		if err != nil {
			t.Errorf("%s: ValidatePackageManifestV2Raw 失败: %v", name, err)
			continue
		}
		if err := ValidatePackageTargetMatrixV2(m.Target); err != nil {
			t.Errorf("%s: ValidatePackageTargetMatrixV2 失败: %v", name, err)
		}
		if err := ValidatePackageProvenanceV2(m); err != nil {
			t.Errorf("%s: ValidatePackageProvenanceV2 失败: %v", name, err)
		}
		if err := ValidateInstallRequirementsV2(m, "1.0.0", nil); err != nil {
			t.Errorf("%s: ValidateInstallRequirementsV2 失败: %v", name, err)
		}
	}

	// 验证 CTL 反例均无法通过 SignPackageManifestV2
	_, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	invalidEntries, err := os.ReadDir(filepath.Join(dir, "invalid"))
	if err != nil {
		t.Fatalf("读 invalid 目录失败: %v", err)
	}
	if len(invalidEntries) == 0 {
		t.Fatal("CTL invalid 样本目录不应为空")
	}
	for _, entry := range invalidEntries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, "invalid", entry.Name()))
		if err != nil {
			t.Fatalf("读反例 %s: %v", entry.Name(), err)
		}
		if _, err := SignPackageManifestV2(priv, raw); err == nil {
			t.Errorf("反例 %s 不应通过 SignPackageManifestV2", entry.Name())
		}
	}
}

func TestPU02ValidPackageBuildVerifyStageTarGzZipAndPlatformIndependent(t *testing.T) {
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	payloadDir := t.TempDir()
	extAssetBytes := []byte("external-wintun-or-asset-bytes\n")
	extSum := sha256.Sum256(extAssetBytes)
	writePayloadFilesPU02(t, payloadDir, map[string][]byte{
		"bin/mynet":              []byte("#!/bin/sh\necho mynet\n"),
		"bin/mynetd":             []byte("#!/bin/sh\necho mynetd\n"),
		"templates/default.conf": []byte("port=8096\n"),
		"assets/ext.dat":         extAssetBytes,
	})

	hostTarget := PackageTargetV2{
		OS:        "linux",
		Arch:      "amd64",
		Libc:      "glibc",
		SDKSeries: "",
	}
	spec := defaultAgentSpecPU02(hostTarget)
	spec.ExternalAssets = []ExternalAssetV2{
		{
			Path:            "assets/ext.dat",
			Source:          "https://upstream.example/ext.dat",
			UpstreamVersion: "1.0.0",
			SHA256:          hex.EncodeToString(extSum[:]),
		},
	}

	for _, ext := range []string{".tgz", ".zip"} {
		t.Run("format_"+ext, func(t *testing.T) {
			archivePath := filepath.Join(t.TempDir(), "mynet-agent"+ext)
			built, err := BuildSignedPackageV2(payloadDir, archivePath, spec, priv)
			if err != nil {
				t.Fatalf("BuildSignedPackageV2(%s) 失败: %v", ext, err)
			}

			stagingRoot := t.TempDir()
			staged, err := VerifyAndStagePackageV2(built.ArchivePath, StagePackageOptionsV2{
				StagingRoot:            stagingRoot,
				ExpectedArchiveSHA256:  built.ArchiveSHA256,
				ExpectedTarget:         &hostTarget,
				ExpectedPackage:        "mynet-agent",
				ExpectedVersion:        "0.5.0-rc.14",
				ExpectedBuildID:        spec.BuildID,
				ExpectedManifestSHA256: built.ManifestSHA256,
				CurrentUpdaterVersion:  "1.2.0",
				TrustedPublicKeys:      []string{pub},
			})
			if err != nil {
				t.Fatalf("VerifyAndStagePackageV2(%s) 失败: %v", ext, err)
			}
			if staged.FileCount != 4 {
				t.Fatalf("FileCount = %d, want 4", staged.FileCount)
			}
			if staged.ManifestSHA256 != built.ManifestSHA256 {
				t.Fatalf("ManifestSHA256 mismatch")
			}

			// 验证权限按本地白名单收敛（Unix 下校验执行位）
			if runtime.GOOS != "windows" {
				stBin, err := os.Stat(filepath.Join(staged.PayloadDir, "bin", "mynet"))
				if err != nil || stBin.Mode().Perm() != 0o755 {
					t.Errorf("白名单可执行文件 bin/mynet 权限=%v err=%v, want 0755", stBin.Mode().Perm(), err)
				}
				stData, err := os.Stat(filepath.Join(staged.PayloadDir, "templates", "default.conf"))
				if err != nil || stData.Mode().Perm() != 0o644 {
					t.Errorf("非白名单数据文件 templates/default.conf 权限=%v err=%v, want 0644", stData.Mode().Perm(), err)
				}
			}

			if err := staged.Cleanup(); err != nil {
				t.Fatalf("Cleanup 失败: %v", err)
			}
			assertStagingRootEmptyPU02(t, stagingRoot)
		})
	}

	// 验证平台无关包（mynet-gui: os=any, arch=all, platform_independent=true）可在任意合法主机目标暂存
	guiPayload := t.TempDir()
	writePayloadFilesPU02(t, guiPayload, map[string][]byte{
		"index.html":        []byte("<html>mynet-gui</html>\n"),
		"assets/app-123.js": []byte("console.log('ok');\n"),
	})
	guiSpec := PackageBuildSpecV2{
		Package:   "mynet-gui",
		Version:   "0.5.0-rc.14",
		BuildID:   "gh-20261218-1-any-all",
		GitCommit: testCommit40PU02,
		Target: PackageTargetV2{
			OS:                  "any",
			Arch:                "all",
			Libc:                "none",
			PlatformIndependent: true,
		},
		Provides: map[string]ProvidedInterfaceV2{
			"gui_assets": {Version: "1.3.0", Features: []string{"upgrade_plan_ui"}},
		},
		Install: InstallDirectiveV2{
			Restart:           []string{},
			MinUpdaterVersion: "1.0.0",
			RebootRequired:    false,
		},
	}
	guiArchive := filepath.Join(t.TempDir(), "mynet-gui.tgz")
	guiBuilt, err := BuildSignedPackageV2(guiPayload, guiArchive, guiSpec, priv)
	if err != nil {
		t.Fatalf("构建 mynet-gui 失败: %v", err)
	}
	openwrtHost := PackageTargetV2{OS: "openwrt", Arch: "arm64", Libc: "musl", SDKSeries: "24.10", ABI: "aarch64_generic"}
	guiStageRoot := t.TempDir()
	guiStaged, err := VerifyAndStagePackageV2(guiBuilt.ArchivePath, StagePackageOptionsV2{
		StagingRoot:           guiStageRoot,
		ExpectedArchiveSHA256: guiBuilt.ArchiveSHA256,
		ExpectedTarget:        &openwrtHost,
		CurrentUpdaterVersion: "1.0.0",
		TrustedPublicKeys:     []string{pub},
	})
	if err != nil {
		t.Fatalf("平台无关 mynet-gui 暂存失败: %v", err)
	}
	_ = guiStaged.Cleanup()
	assertStagingRootEmptyPU02(t, guiStageRoot)
}

func TestPU02SigningDomainSeparationAndTamperRejection(t *testing.T) {
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, otherPriv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	// 1. SignRawV2 拒绝旧 v1 域与未知域
	for _, badDomain := range []string{FileSignDomain, ArtifactSignDomain, "unknown-domain", ""} {
		if _, err := SignRawV2(priv, badDomain, []byte("{}")); err == nil {
			t.Errorf("SignRawV2 不应接受非 v2 域 %q", badDomain)
		}
	}

	payloadDir := t.TempDir()
	binBody := []byte("agent-binary-content")
	writePayloadFilesPU02(t, payloadDir, map[string][]byte{
		"bin/mynet":  binBody,
		"bin/mynetd": binBody,
	})
	hostTarget := PackageTargetV2{OS: "linux", Arch: "amd64", Libc: "glibc"}
	spec := defaultAgentSpecPU02(hostTarget)
	_, manifestRaw, err := GeneratePackageManifestV2(payloadDir, spec)
	if err != nil {
		t.Fatal(err)
	}
	validSig, err := SignPackageManifestV2(priv, manifestRaw)
	if err != nil {
		t.Fatal(err)
	}

	// 用旧 v1 文件域签同一份 MANIFEST.json
	legacyV1Sig, err := SignFileBytes(priv, manifestRaw)
	if err != nil {
		t.Fatal(err)
	}
	// 用 v2 index 域签同一份 MANIFEST.json
	wrongV2DomainSig, err := SignRawV2(priv, DomainPackageIndexV2, manifestRaw)
	if err != nil {
		t.Fatal(err)
	}
	// 用未受信任私钥签同一份 MANIFEST.json
	untrustedSig, err := SignPackageManifestV2(otherPriv, manifestRaw)
	if err != nil {
		t.Fatal(err)
	}
	// 仅在 MANIFEST.json 末尾加一个空格（语义相同但原始字节已变，禁止重序列化验签）
	whitespaceTamperedManifest := append(append([]byte(nil), manifestRaw...), ' ')

	cases := []struct {
		name        string
		manifestRaw []byte
		sig         string
		overrideSHA string
	}{
		{"legacy_v1_sig_rejected", manifestRaw, legacyV1Sig, ""},
		{"wrong_v2_domain_index_rejected", manifestRaw, wrongV2DomainSig, ""},
		{"untrusted_key_rejected", manifestRaw, untrustedSig, ""},
		{"whitespace_tampered_raw_manifest", whitespaceTamperedManifest, validSig, ""},
		{"archive_body_sha_mismatch", manifestRaw, validSig, strings.Repeat("a", 64)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			arch := filepath.Join(t.TempDir(), "pkg.tgz")
			archSHA := writeCustomTarGzPU02(t, arch, []rawTarEntryPU02{
				{name: PackageManifestFilenameV2, body: tc.manifestRaw},
				{name: PackageManifestSigFilenameV2, body: []byte(tc.sig + "\n")},
				{name: "bin/mynet", body: binBody},
				{name: "bin/mynetd", body: binBody},
			})
			wantSHA := archSHA
			if tc.overrideSHA != "" {
				wantSHA = tc.overrideSHA
			}
			stageRoot := t.TempDir()
			if _, err := VerifyAndStagePackageV2(arch, StagePackageOptionsV2{
				CurrentUpdaterVersion: "1.2.0",
				StagingRoot:           stageRoot,
				ExpectedArchiveSHA256: wantSHA,
				ExpectedTarget:        &hostTarget,
				TrustedPublicKeys:     []string{pub},
			}); err == nil {
				t.Fatalf("用例 %s 应当被拒绝", tc.name)
			}
			assertStagingRootEmptyPU02(t, stageRoot)
		})
	}
}

func TestPU02TargetInstallAndProvenanceValidation(t *testing.T) {
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	payloadDir := t.TempDir()
	writePayloadFilesPU02(t, payloadDir, map[string][]byte{
		"bin/mynet":  []byte("mynet"),
		"bin/mynetd": []byte("mynetd"),
	})

	pkgTarget := PackageTargetV2{
		OS:        "openwrt",
		Arch:      "arm64",
		Libc:      "musl",
		SDKSeries: "24.10",
		ABI:       "aarch64_generic",
	}
	spec := defaultAgentSpecPU02(pkgTarget)
	spec.BuildID = "gh-20261218-2-openwrt-arm64"
	arch := filepath.Join(t.TempDir(), "agent-openwrt.tgz")
	built, err := BuildSignedPackageV2(payloadDir, arch, spec, priv)
	if err != nil {
		t.Fatal(err)
	}

	badHostTargets := []struct {
		name string
		host PackageTargetV2
	}{
		{"wrong_os", PackageTargetV2{OS: "linux", Arch: "arm64", Libc: "musl", SDKSeries: "24.10", ABI: "aarch64_generic"}},
		{"wrong_arch", PackageTargetV2{OS: "openwrt", Arch: "amd64", Libc: "musl", SDKSeries: "24.10", ABI: "aarch64_generic"}},
		{"wrong_libc", PackageTargetV2{OS: "openwrt", Arch: "arm64", Libc: "glibc", SDKSeries: "24.10", ABI: "aarch64_generic"}},
		{"wrong_sdk_series", PackageTargetV2{OS: "openwrt", Arch: "arm64", Libc: "musl", SDKSeries: "23.05", ABI: "aarch64_generic"}},
		{"wrong_openwrt_abi", PackageTargetV2{OS: "openwrt", Arch: "arm64", Libc: "musl", SDKSeries: "24.10", ABI: "aarch64_cortex-a53"}},
	}
	for _, tc := range badHostTargets {
		t.Run(tc.name, func(t *testing.T) {
			stageRoot := t.TempDir()
			host := tc.host
			if _, err := VerifyAndStagePackageV2(built.ArchivePath, StagePackageOptionsV2{
				CurrentUpdaterVersion: "1.2.0",
				StagingRoot:           stageRoot,
				ExpectedArchiveSHA256: built.ArchiveSHA256,
				ExpectedTarget:        &host,
				TrustedPublicKeys:     []string{pub},
			}); err == nil {
				t.Fatalf("错误目标 %s 应当被拒绝", tc.name)
			}
			assertStagingRootEmptyPU02(t, stageRoot)
		})
	}

	// 安装要求：当前 updater 版本低于 min_updater_version
	t.Run("updater_too_old", func(t *testing.T) {
		stageRoot := t.TempDir()
		if _, err := VerifyAndStagePackageV2(built.ArchivePath, StagePackageOptionsV2{
			StagingRoot:           stageRoot,
			ExpectedArchiveSHA256: built.ArchiveSHA256,
			ExpectedTarget:        &pkgTarget,
			CurrentUpdaterVersion: "0.9.9",
			TrustedPublicKeys:     []string{pub},
		}); err == nil {
			t.Fatal("低版本 updater 应当被拒绝")
		}
		assertStagingRootEmptyPU02(t, stageRoot)
	})

	// 安装要求：restart 服务超出收窄白名单
	t.Run("restart_service_narrowed_out", func(t *testing.T) {
		stageRoot := t.TempDir()
		if _, err := VerifyAndStagePackageV2(built.ArchivePath, StagePackageOptionsV2{
			CurrentUpdaterVersion:  "1.2.0",
			StagingRoot:            stageRoot,
			ExpectedArchiveSHA256:  built.ArchiveSHA256,
			ExpectedTarget:         &pkgTarget,
			AllowedRestartServices: []string{"gnb"},
			TrustedPublicKeys:      []string{pub},
		}); err == nil {
			t.Fatal("超出允许重启服务范围应当被拒绝")
		}
		assertStagingRootEmptyPU02(t, stageRoot)
	})

	// 绑定不匹配：ExpectedPackage / ExpectedVersion / ExpectedBuildID / ExpectedManifestSHA256
	t.Run("expected_bindings_mismatch", func(t *testing.T) {
		stageRoot := t.TempDir()
		if _, err := VerifyAndStagePackageV2(built.ArchivePath, StagePackageOptionsV2{
			CurrentUpdaterVersion:  "1.2.0",
			StagingRoot:            stageRoot,
			ExpectedArchiveSHA256:  built.ArchiveSHA256,
			ExpectedTarget:         &pkgTarget,
			ExpectedManifestSHA256: strings.Repeat("b", 64),
			TrustedPublicKeys:      []string{pub},
		}); err == nil {
			t.Fatal("ExpectedManifestSHA256 不匹配应当被拒绝")
		}
		assertStagingRootEmptyPU02(t, stageRoot)
	})

	// 构建来源：external_assets 摘要与文件不一致，GeneratePackageManifestV2 必须拒绝
	t.Run("bad_external_asset_sha", func(t *testing.T) {
		badSpec := defaultAgentSpecPU02(pkgTarget)
		badSpec.ExternalAssets = []ExternalAssetV2{
			{
				Path:   "bin/mynet",
				Source: "https://upstream.example/mynet",
				SHA256: strings.Repeat("f", 64),
			},
		}
		if _, _, err := GeneratePackageManifestV2(payloadDir, badSpec); err == nil {
			t.Fatal("external_assets 摘要与 files 不一致应当被拒绝")
		}
	})
}

func TestPU02ArchiveSecurityFileSetAndResourceLimits(t *testing.T) {
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	payloadDir := t.TempDir()
	mynetBody := []byte("mynet-bin")
	mynetdBody := []byte("mynetd-bin")
	writePayloadFilesPU02(t, payloadDir, map[string][]byte{
		"bin/mynet":  mynetBody,
		"bin/mynetd": mynetdBody,
	})
	hostTarget := PackageTargetV2{OS: "linux", Arch: "amd64", Libc: "glibc"}
	spec := defaultAgentSpecPU02(hostTarget)
	_, manifestRaw, err := GeneratePackageManifestV2(payloadDir, spec)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := SignPackageManifestV2(priv, manifestRaw)
	if err != nil {
		t.Fatal(err)
	}

	baseEntries := []rawTarEntryPU02{
		{name: PackageManifestFilenameV2, body: manifestRaw},
		{name: PackageManifestSigFilenameV2, body: []byte(sig + "\n")},
		{name: "bin/mynet", body: mynetBody},
		{name: "bin/mynetd", body: mynetdBody},
	}

	tarCases := []struct {
		name    string
		entries []rawTarEntryPU02
		limits  UnpackLimitsV2
	}{
		{
			name: "missing_declared_file",
			entries: []rawTarEntryPU02{
				baseEntries[0], baseEntries[1], baseEntries[2],
			},
		},
		{
			name:    "undeclared_extra_file",
			entries: append(append([]rawTarEntryPU02(nil), baseEntries...), rawTarEntryPU02{name: "bin/extra", body: []byte("sneaky")}),
		},
		{
			name: "tampered_file_content",
			entries: []rawTarEntryPU02{
				baseEntries[0], baseEntries[1],
				{name: "bin/mynet", body: []byte("TAMPERED!")},
				baseEntries[3],
			},
		},
		{
			name:    "duplicate_archive_path",
			entries: append(append([]rawTarEntryPU02(nil), baseEntries...), rawTarEntryPU02{name: "bin/mynet", body: mynetBody}),
		},
		{
			name:    "case_collision_file",
			entries: append(append([]rawTarEntryPU02(nil), baseEntries...), rawTarEntryPU02{name: "bin/MyNet", body: mynetBody}),
		},
		{
			name:    "case_collision_implicit_dir",
			entries: append(append([]rawTarEntryPU02(nil), baseEntries...), rawTarEntryPU02{name: "Bin/extra", body: []byte("x")}),
		},
		{
			name:    "path_traversal_dotdot",
			entries: append(append([]rawTarEntryPU02(nil), baseEntries...), rawTarEntryPU02{name: "../escape.txt", body: []byte("x")}),
		},
		{
			name:    "path_traversal_absolute",
			entries: append(append([]rawTarEntryPU02(nil), baseEntries...), rawTarEntryPU02{name: "/tmp/escape.txt", body: []byte("x")}),
		},
		{
			name:    "path_traversal_windows_drive",
			entries: append(append([]rawTarEntryPU02(nil), baseEntries...), rawTarEntryPU02{name: "C:/escape.txt", body: []byte("x")}),
		},
		{
			name:    "symlink_entry",
			entries: append(append([]rawTarEntryPU02(nil), baseEntries...), rawTarEntryPU02{name: "bin/link", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"}),
		},
		{
			name:    "hardlink_entry",
			entries: append(append([]rawTarEntryPU02(nil), baseEntries...), rawTarEntryPU02{name: "bin/hlink", typeflag: tar.TypeLink, linkname: "bin/mynet"}),
		},
		{
			name:    "fifo_special_file",
			entries: append(append([]rawTarEntryPU02(nil), baseEntries...), rawTarEntryPU02{name: "bin/pipe", typeflag: tar.TypeFifo}),
		},
		{
			name:    "char_device_special_file",
			entries: append(append([]rawTarEntryPU02(nil), baseEntries...), rawTarEntryPU02{name: "bin/devc", typeflag: tar.TypeChar}),
		},
		{
			name:    "exceed_max_files",
			entries: baseEntries,
			limits:  UnpackLimitsV2{MaxFiles: 1},
		},
		{
			name:    "exceed_max_single_file_bytes",
			entries: baseEntries,
			limits:  UnpackLimitsV2{MaxSingleFileBytes: 4},
		},
		{
			name:    "exceed_max_total_unpacked_bytes_bomb",
			entries: append(append([]rawTarEntryPU02(nil), baseEntries...), rawTarEntryPU02{name: "bin/zeros", body: bytes.Repeat([]byte("A"), 64*1024)}),
			limits:  UnpackLimitsV2{MaxTotalUnpackedBytes: 1024},
		},
		{
			name:    "exceed_max_archive_bytes",
			entries: baseEntries,
			limits:  UnpackLimitsV2{MaxArchiveBytes: 32},
		},
		{
			name:    "exceed_max_manifest_bytes",
			entries: baseEntries,
			limits:  UnpackLimitsV2{MaxManifestBytes: 32},
		},
	}

	for _, tc := range tarCases {
		t.Run("tar_"+tc.name, func(t *testing.T) {
			arch := filepath.Join(t.TempDir(), "bad.tgz")
			archSHA := writeCustomTarGzPU02(t, arch, tc.entries)
			stageRoot := t.TempDir()
			if _, err := VerifyAndStagePackageV2(arch, StagePackageOptionsV2{
				CurrentUpdaterVersion: "1.2.0",
				StagingRoot:           stageRoot,
				ExpectedArchiveSHA256: archSHA,
				ExpectedTarget:        &hostTarget,
				TrustedPublicKeys:     []string{pub},
				Limits:                tc.limits,
			}); err == nil {
				t.Fatalf("恶意/异常归档 %s 应当被拒绝", tc.name)
			}
			assertStagingRootEmptyPU02(t, stageRoot)
		})
	}

	// Zip 专项：符号链接与超额压缩炸弹
	t.Run("zip_symlink_rejected", func(t *testing.T) {
		arch := filepath.Join(t.TempDir(), "symlink.zip")
		archSHA := writeCustomZipPU02(t, arch, []rawZipEntryPU02{
			{name: PackageManifestFilenameV2, body: manifestRaw},
			{name: PackageManifestSigFilenameV2, body: []byte(sig + "\n")},
			{name: "bin/mynet", body: mynetBody},
			{name: "bin/mynetd", body: mynetdBody},
			{name: "bin/evil_link", mode: os.ModeSymlink | 0o777, body: []byte("/etc/passwd")},
		})
		stageRoot := t.TempDir()
		if _, err := VerifyAndStagePackageV2(arch, StagePackageOptionsV2{
			CurrentUpdaterVersion: "1.2.0",
			StagingRoot:           stageRoot,
			ExpectedArchiveSHA256: archSHA,
			ExpectedTarget:        &hostTarget,
			TrustedPublicKeys:     []string{pub},
		}); err == nil {
			t.Fatal("zip 符号链接应当被拒绝")
		}
		assertStagingRootEmptyPU02(t, stageRoot)
	})

	t.Run("zip_bomb_exceeds_total_limit", func(t *testing.T) {
		arch := filepath.Join(t.TempDir(), "bomb.zip")
		archSHA := writeCustomZipPU02(t, arch, []rawZipEntryPU02{
			{name: PackageManifestFilenameV2, body: manifestRaw},
			{name: PackageManifestSigFilenameV2, body: []byte(sig + "\n")},
			{name: "bin/mynet", body: bytes.Repeat([]byte{0}, 128*1024)},
			{name: "bin/mynetd", body: mynetdBody},
		})
		stageRoot := t.TempDir()
		if _, err := VerifyAndStagePackageV2(arch, StagePackageOptionsV2{
			CurrentUpdaterVersion: "1.2.0",
			StagingRoot:           stageRoot,
			ExpectedArchiveSHA256: archSHA,
			ExpectedTarget:        &hostTarget,
			TrustedPublicKeys:     []string{pub},
			Limits:                UnpackLimitsV2{MaxTotalUnpackedBytes: 2048},
		}); err == nil {
			t.Fatal("zip 超额解压应当被拒绝")
		}
		assertStagingRootEmptyPU02(t, stageRoot)
	})
}

func TestPU02FailureCleanupActiveDirUntouchedAndZeroPayloadExecution(t *testing.T) {
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	// 构造模拟活动安装根目录（包含活动二进制、用户配置、设备身份与私钥）
	activeRoot := t.TempDir()
	writePayloadFilesPU02(t, activeRoot, map[string][]byte{
		"bin/mynet":                          []byte("active-mynet-v0.5.0-rc.13\n"),
		"bin/mynetd":                         []byte("active-mynetd-v0.5.0-rc.13\n"),
		"conf/local/system.json":             []byte(`{"node_id":"1001","mode":"online"}` + "\n"),
		"conf/local/1001/security/1001.priv": []byte("test-only-dummy-identity-material-not-a-real-key\n"),
		"conf/local/1001/security/1001.pub":  []byte("test-only-dummy-public-material\n"),
		"var/state/active_generation.json":   []byte(`{"generation":"gen-0001"}` + "\n"),
	})

	beforeDigest, beforeCount := snapshotDirTreePU02(t, activeRoot)

	// 构造带可执行金丝雀脚本的载荷：若校验阶段任何分支误运行包内程序，会创建 canaryMarker
	canaryDir := t.TempDir()
	canaryMarker := filepath.Join(canaryDir, "PAYLOAD_EXECUTED")
	canaryScript := []byte(fmt.Sprintf("#!/bin/sh\necho executed > %q\n", canaryMarker))

	payloadDir := t.TempDir()
	writePayloadFilesPU02(t, payloadDir, map[string][]byte{
		"bin/mynet":  canaryScript,
		"bin/mynetd": canaryScript,
	})
	hostTarget := PackageTargetV2{OS: "linux", Arch: "amd64", Libc: "glibc"}
	spec := defaultAgentSpecPU02(hostTarget)
	_, manifestRaw, err := GeneratePackageManifestV2(payloadDir, spec)
	if err != nil {
		t.Fatal(err)
	}
	validSig, err := SignPackageManifestV2(priv, manifestRaw)
	if err != nil {
		t.Fatal(err)
	}

	stagingRoot := filepath.Join(t.TempDir(), "staging")

	// 连续注入 4 类失败：签名错误、内容篡改、额外文件、路径穿越
	failures := []struct {
		name    string
		entries []rawTarEntryPU02
	}{
		{
			name: "bad_signature",
			entries: []rawTarEntryPU02{
				{name: PackageManifestFilenameV2, body: manifestRaw},
				{name: PackageManifestSigFilenameV2, body: []byte(validSig[:len(validSig)-4] + "AAAA\n")},
				{name: "bin/mynet", mode: 0o755, body: canaryScript},
				{name: "bin/mynetd", mode: 0o755, body: canaryScript},
			},
		},
		{
			name: "tampered_payload",
			entries: []rawTarEntryPU02{
				{name: PackageManifestFilenameV2, body: manifestRaw},
				{name: PackageManifestSigFilenameV2, body: []byte(validSig + "\n")},
				{name: "bin/mynet", mode: 0o755, body: append(append([]byte(nil), canaryScript...), '\n')},
				{name: "bin/mynetd", mode: 0o755, body: canaryScript},
			},
		},
		{
			name: "undeclared_extra",
			entries: []rawTarEntryPU02{
				{name: PackageManifestFilenameV2, body: manifestRaw},
				{name: PackageManifestSigFilenameV2, body: []byte(validSig + "\n")},
				{name: "bin/mynet", mode: 0o755, body: canaryScript},
				{name: "bin/mynetd", mode: 0o755, body: canaryScript},
				{name: "bin/sneaky.sh", mode: 0o755, body: canaryScript},
			},
		},
		{
			name: "path_escape",
			entries: []rawTarEntryPU02{
				{name: PackageManifestFilenameV2, body: manifestRaw},
				{name: PackageManifestSigFilenameV2, body: []byte(validSig + "\n")},
				{name: "bin/mynet", mode: 0o755, body: canaryScript},
				{name: "bin/mynetd", mode: 0o755, body: canaryScript},
				{name: "../../conf/local/system.json", body: []byte("hijacked")},
			},
		},
	}

	for _, f := range failures {
		arch := filepath.Join(t.TempDir(), f.name+".tgz")
		archSHA := writeCustomTarGzPU02(t, arch, f.entries)
		if _, err := VerifyAndStagePackageV2(arch, StagePackageOptionsV2{
			CurrentUpdaterVersion: "1.2.0",
			StagingRoot:           stagingRoot,
			ExpectedArchiveSHA256: archSHA,
			ExpectedTarget:        &hostTarget,
			TrustedPublicKeys:     []string{pub},
		}); err == nil {
			t.Fatalf("失败场景 %s 应当被拒绝", f.name)
		}
		assertStagingRootEmptyPU02(t, stagingRoot)
	}

	// 证据 1：包内金丝雀程序从未被执行
	if _, err := os.Stat(canaryMarker); !os.IsNotExist(err) {
		t.Fatalf("包内程序在校验失败路径被意外执行（金丝雀文件存在: %s）", canaryMarker)
	}

	// 证据 2：活动目录、用户配置、设备身份与密钥目录树摘要前后完全一致
	afterDigest, afterCount := snapshotDirTreePU02(t, activeRoot)
	if beforeDigest != afterDigest || beforeCount != afterCount {
		t.Fatalf("活动目录在失败校验后发生变化: before=(%s,%d) after=(%s,%d)",
			beforeDigest, beforeCount, afterDigest, afterCount)
	}
	t.Logf("活动目录不变证据: entries=%d before_sha256=%s after_sha256=%s canary_executed=false staging_leftover=0",
		afterCount, beforeDigest, afterDigest)
}
