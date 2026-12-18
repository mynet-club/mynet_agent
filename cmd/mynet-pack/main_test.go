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
	if err := pack(spec, payload, out, "beta", key, "", "", false); err != nil {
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
	if err := pack(spec, payload, out, "beta", key, "", "", false); err == nil {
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
	if err := verifyGNBBuild(dir, sums, "", programs); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "gnb_ctl"), []byte("other build"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := verifyGNBBuild(dir, sums, "", programs); err == nil {
		t.Fatal("GNB from a different build was accepted")
	}
}
