package upgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// findPU01FixturesDir 查找同 workspace 下的 mynet_ctl PU01 跨语言样本目录。
// 支持通过环境变量 MYNET_PU01_FIXTURES 显式指定，或按 worktree/workspace 相对路径定位。
func findPU01FixturesDir(t *testing.T) string {
	t.Helper()
	candidates := []string{
		os.Getenv("MYNET_PU01_FIXTURES"),
		filepath.Join("..", "..", "..", "mynet_ctl", "docs", "knowledge-base", "spec", "fixtures", "package-upgrade-v2.1"),
	}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if st, err := os.Stat(filepath.Join(c, "version-vectors.json")); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

type pu01VersionVectors struct {
	CompareCases []struct {
		ID   string `json:"id"`
		A    string `json:"a"`
		B    string `json:"b"`
		Want int    `json:"want"`
	} `json:"compare_cases"`
	InvalidVersions []struct {
		ID    string `json:"id"`
		Input string `json:"input"`
	} `json:"invalid_versions"`
	RangeCases []struct {
		ID      string `json:"id"`
		Version string `json:"version"`
		Range   string `json:"range"`
		Want    bool   `json:"want"`
	} `json:"range_cases"`
	InvalidRanges []struct {
		ID    string `json:"id"`
		Range string `json:"range"`
	} `json:"invalid_ranges"`
	CapabilityCases []struct {
		ID       string   `json:"id"`
		Provided []string `json:"provided"`
		Required []string `json:"required"`
		Want     bool     `json:"want"`
	} `json:"capability_cases"`
}

func TestPU01VersionAndRangeContracts(t *testing.T) {
	// 内置核心向量，确保独立单仓 clone 时无需 skip 也能全量执行
	builtinCompare := []struct {
		id, a, b string
		want     int
	}{
		{"rc9-vs-rc10", "v0.5.0-rc.9", "v0.5.0-rc.10", -1},
		{"rc10-vs-stable", "0.5.0-rc.10", "0.5.0", -1},
		{"pre-beta-lt-dev", "0.5.0-beta.1", "0.5.0-dev.1", -1},
		{"pre-p-lt-stable", "1.0.0-p.1", "1.0.0", -1},
		{"build-meta-ignored", "1.2.3+build.1", "1.2.3+build.2", 0},
		{"legacy-gnb-a", "v1.6.0.a", "v1.6.0", -1},
		{"legacy-four-part", "v0.9.8.9", "v0.9.8.10", -1},
		{"legacy-two-part", "v1.2", "1.2.0", 0},
	}
	for _, c := range builtinCompare {
		got, err := CompareVersionsV2(c.a, c.b)
		if err != nil || got != c.want {
			t.Fatalf("builtin %s: CompareVersionsV2(%q,%q)=(%d,%v), want (%d,nil)", c.id, c.a, c.b, got, err, c.want)
		}
	}

	dir := findPU01FixturesDir(t)
	if dir == "" {
		t.Log("mynet_ctl fixtures 目录未挂载，仅执行内置核心向量")
		return
	}

	raw, err := os.ReadFile(filepath.Join(dir, "version-vectors.json"))
	if err != nil {
		t.Fatalf("读取 version-vectors.json 失败: %v", err)
	}
	var vec pu01VersionVectors
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatalf("解析 version-vectors.json 失败: %v", err)
	}

	for _, c := range vec.CompareCases {
		got, err := CompareVersionsV2(c.A, c.B)
		if err != nil {
			t.Errorf("case %s (%q vs %q) 意外报错: %v", c.ID, c.A, c.B, err)
			continue
		}
		if got != c.Want {
			t.Errorf("case %s (%q vs %q) = %d, want %d", c.ID, c.A, c.B, got, c.Want)
		}
		rev, err := CompareVersionsV2(c.B, c.A)
		if err != nil || rev != -c.Want {
			t.Errorf("case %s 反对称性失败: (%d, %v), want %d", c.ID, rev, err, -c.Want)
		}
	}

	for _, c := range vec.InvalidVersions {
		if _, err := ParseVersionV2(c.Input, true); err == nil {
			t.Errorf("invalid_version %s (%q) 应当报错但通过了", c.ID, c.Input)
		}
	}

	for _, c := range vec.RangeCases {
		got, err := MatchVersionRangeV2(c.Version, c.Range)
		if err != nil {
			t.Errorf("range %s (%q in %q) 意外报错: %v", c.ID, c.Version, c.Range, err)
			continue
		}
		if got != c.Want {
			t.Errorf("range %s (%q in %q) = %v, want %v", c.ID, c.Version, c.Range, got, c.Want)
		}
	}

	for _, c := range vec.InvalidRanges {
		if _, err := MatchVersionRangeV2("1.6.0", c.Range); err == nil {
			t.Errorf("invalid_range %s (%q) 应当报错但通过了", c.ID, c.Range)
		}
	}

	for _, c := range vec.CapabilityCases {
		if got := MatchCapabilitiesV2(c.Provided, c.Required); got != c.Want {
			t.Errorf("capability %s = %v, want %v", c.ID, got, c.Want)
		}
	}
}

func TestPU01ManifestStrictnessAndDuplicateKeys(t *testing.T) {
	// 内置重复键反例，保证单仓无 fixtures 也能覆盖
	dupRaw := []byte(`{"schema":2,"package":"mynet-agent","version":"0.5.0","version":"0.6.0"}`)
	if err := CheckNoDuplicateJSONKeys(dupRaw); err == nil {
		t.Fatal("重复键 JSON 应当被拒绝")
	}

	dir := findPU01FixturesDir(t)
	if dir == "" {
		return
	}

	for _, name := range []string{"package-manifest-agent.json", "package-manifest-gui.json"} {
		raw, err := os.ReadFile(filepath.Join(dir, "valid", name))
		if err != nil {
			t.Fatalf("读取正例 %s 失败: %v", name, err)
		}
		m, err := ValidatePackageManifestV2Raw(raw)
		if err != nil {
			t.Errorf("正例 %s 校验失败: %v", name, err)
			continue
		}
		if m.Schema != ContractV2Schema {
			t.Errorf("正例 %s schema = %d, want 2", name, m.Schema)
		}
	}

	for _, name := range []string{
		"unknown-schema.json",
		"duplicate-keys.json",
		"path-traversal.json",
		"unknown-install-action.json",
		"case-collision-files.json",
		"missing-target.json", "missing-reboot.json", "windows-drive.json", "invalid-build.json", "case-alias.json",
	} {
		raw, err := os.ReadFile(filepath.Join(dir, "invalid", name))
		if err != nil {
			t.Fatalf("读取反例 %s 失败: %v", name, err)
		}
		if _, err := ValidatePackageManifestV2Raw(raw); err == nil {
			t.Errorf("反例 %s 应当被拒绝但通过了", name)
		}
	}
}

func TestPU01SigningVectorsCrossLanguage(t *testing.T) {
	dir := findPU01FixturesDir(t)
	if dir == "" {
		return
	}

	raw, err := os.ReadFile(filepath.Join(dir, "signing-vectors.json"))
	if err != nil {
		t.Fatalf("读取 signing-vectors.json 失败: %v", err)
	}
	var sv struct {
		TestPublicKeyB64 string `json:"test_public_key_b64"`
		TestKeyID        string `json:"test_key_id"`
		ValidVectors     []struct {
			ID                   string `json:"id"`
			File                 string `json:"file"`
			SigFile              string `json:"sig_file"`
			Domain               string `json:"domain"`
			RawSize              int    `json:"raw_size"`
			RawSHA256            string `json:"raw_sha256"`
			SigningPayloadSHA256 string `json:"signing_payload_sha256"`
			Signature            string `json:"signature"`
		} `json:"valid_vectors"`
		LegacyFileV1Vector struct {
			Domain             string `json:"domain"`
			RawUTF8            string `json:"raw_utf8"`
			SigningPayloadUTF8 string `json:"signing_payload_utf8"`
			Signature          string `json:"signature"`
		} `json:"legacy_file_v1_vector"`
		InvalidVectors []struct {
			ID        string `json:"id"`
			File      string `json:"file"`
			Domain    string `json:"domain"`
			Signature string `json:"signature"`
		} `json:"invalid_vectors"`
	}
	if err := json.Unmarshal(raw, &sv); err != nil {
		t.Fatalf("解析 signing-vectors.json 失败: %v", err)
	}

	pub, err := ParsePublicKey(sv.TestPublicKeyB64)
	if err != nil {
		t.Fatalf("解析测试公钥失败: %v", err)
	}
	if gotID := KeyID(pub); gotID != sv.TestKeyID {
		t.Fatalf("KeyID = %q, want %q", gotID, sv.TestKeyID)
	}
	trusted := []string{sv.TestPublicKeyB64}

	for _, v := range sv.ValidVectors {
		content, err := os.ReadFile(filepath.Join(dir, v.File))
		if err != nil {
			t.Fatalf("读 %s: %v", v.File, err)
		}
		sigBytes, err := os.ReadFile(filepath.Join(dir, v.SigFile))
		if err != nil {
			t.Fatalf("读 %s: %v", v.SigFile, err)
		}
		if strings.TrimSpace(string(sigBytes)) != v.Signature {
			t.Errorf("%s: .sig 文件内容与向量不一致", v.ID)
		}
		if len(content) != v.RawSize {
			t.Errorf("%s: size=%d, want %d", v.ID, len(content), v.RawSize)
		}
		sum := sha256.Sum256(content)
		if hex.EncodeToString(sum[:]) != v.RawSHA256 {
			t.Errorf("%s: raw sha256 mismatch", v.ID)
		}
		payload, err := BuildSigningPayloadV2(v.Domain, content)
		if err != nil {
			t.Fatalf("%s: BuildSigningPayloadV2: %v", v.ID, err)
		}
		psum := sha256.Sum256(payload)
		if hex.EncodeToString(psum[:]) != v.SigningPayloadSHA256 {
			t.Errorf("%s: payload sha256 mismatch", v.ID)
		}
		if err := VerifyRawSignatureV2(v.Domain, content, v.Signature, trusted); err != nil {
			t.Errorf("%s: 合法签名验签失败: %v", v.ID, err)
		}
		// 篡改 1 字节必须失败
		tampered := append(append([]byte(nil), content...), ' ')
		if err := VerifyRawSignatureV2(v.Domain, tampered, v.Signature, trusted); err == nil {
			t.Errorf("%s: 篡改 1 字节后应当验签失败", v.ID)
		}
	}

	// 旧 mynet-release-file-v1 向量
	lv := sv.LegacyFileV1Vector
	lp, err := BuildSigningPayloadV2(lv.Domain, []byte(lv.RawUTF8))
	if err != nil || string(lp) != lv.SigningPayloadUTF8 {
		t.Fatalf("legacy payload mismatch: got %q, err %v", string(lp), err)
	}
	if err := VerifyRawSignatureV2(lv.Domain, []byte(lv.RawUTF8), lv.Signature, trusted); err != nil {
		t.Errorf("legacy v1 签名验签失败: %v", err)
	}
	if err := VerifyFileBytesSignature(lv.Signature, []byte(lv.RawUTF8), trusted); err != nil {
		t.Errorf("既有 VerifyFileBytesSignature 验签失败: %v", err)
	}

	// 反例必须全部拒绝
	for _, iv := range sv.InvalidVectors {
		content, err := os.ReadFile(filepath.Join(dir, iv.File))
		if err != nil {
			t.Fatalf("读 %s: %v", iv.File, err)
		}
		if err := VerifyRawSignatureV2(iv.Domain, content, iv.Signature, trusted); err == nil {
			t.Errorf("签名反例 %s 应当被拒绝", iv.ID)
		}
	}
}

func TestPU01LegacyProductMapping(t *testing.T) {
	cases := map[string]string{
		"mynet_agent":   "mynet-cli",
		"mynet_lite":    "mynet-lite",
		"mynet_desktop": "mynet",
		"tui":           "mynet-cli",
		"client":        "mynet-cli",
		"utc":           "utc-client",
		"luci":          "luci-app-mynet",
		"lua":           "luci-app-mynet",
	}
	for oldID, wantTarget := range cases {
		m, ok := ResolveLegacyProduct(oldID)
		if !ok || m.TargetID != wantTarget {
			t.Errorf("ResolveLegacyProduct(%q) = (%+v, %v), want target %q", oldID, m, ok, wantTarget)
		}
	}
}
