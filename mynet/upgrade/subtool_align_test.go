package upgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestParseOpenWrtSeries(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{raw: "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='25.12.6'\n", want: "25.12"},
		{raw: "DISTRIB_RELEASE=\"24.10.2\"\n", want: "24.10"},
		{raw: "DISTRIB_RELEASE=23.05.5\n", want: "23.05"},
		{raw: "DISTRIB_ID='Ubuntu'\n", want: ""},
	}
	for _, tc := range cases {
		if got := ParseOpenWrtSeries(tc.raw); got != tc.want {
			t.Fatalf("ParseOpenWrtSeries(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestSelectCandidateOpenWrtSeriesAndTargetVersion(t *testing.T) {
	all := []Artifact{
		{
			Product:        "gnb",
			Component:      ComponentGNB,
			Platform:       "openwrt/amd64",
			Version:        "v1.6.9-owrt24.10",
			Filename:       "gnb_openwrt_amd64_v1.6.9-owrt24.10.tar.gz",
			Ext:            "tar.gz",
			Kind:           "archive",
			Channel:        "stable",
			RolloutPercent: 100,
		},
		{
			Product:        "gnb",
			Component:      ComponentGNB,
			Platform:       "openwrt/amd64",
			Version:        "v1.6.9-owrt25.12",
			Filename:       "gnb_openwrt_amd64_v1.6.9-owrt25.12.apk",
			Ext:            "apk",
			Kind:           "apk",
			Channel:        "stable",
			RolloutPercent: 100,
		},
		{
			Product:        "gnb",
			Component:      ComponentGNB,
			Platform:       "openwrt/amd64",
			Version:        "v1.6.8-owrt25.12",
			Filename:       "gnb_openwrt_amd64_v1.6.8-owrt25.12.tar.gz",
			Ext:            "tar.gz",
			Kind:           "archive",
			Channel:        "stable",
			RolloutPercent: 100,
		},
	}

	cand, reason := SelectCandidate(all, CandidateRequest{
		Product:        "gnb",
		Component:      ComponentGNB,
		Platform:       "openwrt/amd64",
		OpenWrtSeries:  "25.12",
		CurrentVersion: "0.0.0",
		Channel:        "stable",
	})
	if cand == nil {
		t.Fatalf("expected 25.12 archive candidate, got nil (%s)", reason)
	}
	if cand.Version != "v1.6.8-owrt25.12" {
		t.Fatalf("got %s, want v1.6.8-owrt25.12 (must skip .apk and prefer 25.12)", cand.Version)
	}

	// 同版本缺件补齐（ForceReinstall=true）应允许选中同版本产物
	cand2, reason2 := SelectCandidate(all, CandidateRequest{
		Product:        "gnb",
		Component:      ComponentGNB,
		Platform:       "openwrt/amd64",
		OpenWrtSeries:  "25.12",
		CurrentVersion: "v1.6.8-owrt25.12",
		ForceReinstall: true,
		Channel:        "stable",
	})
	if cand2 == nil || cand2.Version != "v1.6.8-owrt25.12" {
		t.Fatalf("ForceReinstall should allow same-version supplement, got %v (%s)", cand2, reason2)
	}

	// TargetVersion 拉齐（不带 owrt 后缀也应命中对应 owrt 系列）
	cand3, reason3 := SelectCandidate(all, CandidateRequest{
		Product:        "gnb",
		Component:      ComponentGNB,
		Platform:       "openwrt/amd64",
		OpenWrtSeries:  "25.12",
		CurrentVersion: "v1.6.0",
		TargetVersion:  "v1.6.8",
		Channel:        "stable",
	})
	if cand3 == nil || cand3.Version != "v1.6.8-owrt25.12" {
		t.Fatalf("TargetVersion v1.6.8 should match v1.6.8-owrt25.12, got %v (%s)", cand3, reason3)
	}
}

func TestGNBSuiteStatus(t *testing.T) {
	dir := t.TempDir()
	ok, missing := GNBSuiteStatus(dir)
	if ok || len(missing) != 4 {
		t.Fatalf("empty dir: ok=%v missing=%v, want false & 4 missing", ok, missing)
	}
	for _, name := range []string{"gnb", "gnb_ctl", "gnb_es"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("bin"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ok, missing = GNBSuiteStatus(dir)
	if ok || len(missing) != 1 || missing[0] != "gnb_crypto" {
		t.Fatalf("partial suite: ok=%v missing=%v, want [gnb_crypto]", ok, missing)
	}
	if err := os.WriteFile(filepath.Join(dir, "gnb_crypto"), []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	ok, missing = GNBSuiteStatus(dir)
	if !ok || len(missing) != 0 {
		t.Fatalf("complete suite: ok=%v missing=%v, want true & empty", ok, missing)
	}
}

func TestAlignTipsKBFromBundledBaseline(t *testing.T) {
	prefix := t.TempDir()
	confLocal := t.TempDir()
	payload := []byte(`{"version":"2026.12.16","articles":[]}`)
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	bundled := filepath.Join(prefix, "share", "tips-kb.json")
	if err := os.MkdirAll(filepath.Dir(bundled), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundled, payload, 0o644); err != nil {
		t.Fatal(err)
	}

	m := &ReleaseManifest{
		Schema:         2,
		ProductVersion: "v0.5.0-rc.13",
		Components: ReleaseManifestComponents{
			TipsKB: TipsKBComponent{
				Version: "2026.12.16",
				SHA256:  wantSHA,
			},
		},
	}
	ver, err := AlignTipsKB(m, prefix, confLocal, "", nil)
	if err != nil {
		t.Fatalf("AlignTipsKB failed: %v", err)
	}
	if ver != "2026.12.16" {
		t.Fatalf("got version %q, want 2026.12.16", ver)
	}
	got, err := os.ReadFile(filepath.Join(confLocal, "tips_kb.json"))
	if err != nil || string(got) != string(payload) {
		t.Fatalf("runtime tips_kb.json mismatch: err=%v got=%q", err, string(got))
	}
}
