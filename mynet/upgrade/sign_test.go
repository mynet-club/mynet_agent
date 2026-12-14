package upgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testMeta() ArtifactSignMeta {
	h := sha256.Sum256([]byte("dummy-binary-payload"))
	return ArtifactSignMeta{
		Product:  "mynet_agent",
		Version:  "v0.5.0-rc.1",
		Platform: "linux",
		Arch:     "amd64",
		Filename: "mynet_agent_linux_amd64_v0.5.0-rc.1.tgz",
		Size:     123456,
		SHA256:   hex.EncodeToString(h[:]),
	}
}

func TestSignAndVerifyArtifact_RoundtripAndKeyRotation(t *testing.T) {
	pub1, priv1, kid1, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair #1: %v", err)
	}
	pub2, _, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair #2: %v", err)
	}

	meta := testMeta()
	sig, err := SignArtifact(priv1, meta)
	if err != nil {
		t.Fatalf("SignArtifact: %v", err)
	}
	if !strings.HasPrefix(sig, "v1:"+kid1+":") {
		t.Fatalf("unexpected signature prefix: %s", sig)
	}

	// 双公钥轮换列表应验签通过
	if err := VerifyArtifactSignature(sig, meta, []string{pub2, pub1}); err != nil {
		t.Fatalf("VerifyArtifactSignature failed with valid key in rotation list: %v", err)
	}

	// 仅含不匹配公钥时必须拒绝
	if err := VerifyArtifactSignature(sig, meta, []string{pub2}); err == nil {
		t.Fatal("expected error when trusted keys do not contain signer key")
	}
}

func TestVerifyArtifact_RejectsAnyFieldTampering(t *testing.T) {
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	meta := testMeta()
	sig, err := SignArtifact(priv, meta)
	if err != nil {
		t.Fatalf("SignArtifact: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(m *ArtifactSignMeta)
	}{
		{"product", func(m *ArtifactSignMeta) { m.Product = "gnb" }},
		{"version", func(m *ArtifactSignMeta) { m.Version = "v0.5.0" }},
		{"platform", func(m *ArtifactSignMeta) { m.Platform = "darwin" }},
		{"arch", func(m *ArtifactSignMeta) { m.Arch = "arm64" }},
		{"filename", func(m *ArtifactSignMeta) { m.Filename = "other.tgz" }},
		{"size", func(m *ArtifactSignMeta) { m.Size++ }},
		{"sha256", func(m *ArtifactSignMeta) { m.SHA256 = strings.Repeat("0", 64) }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tampered := meta
			tc.mutate(&tampered)
			if err := VerifyArtifactSignature(sig, tampered, []string{pub}); err == nil {
				t.Fatalf("tampered %s was accepted", tc.name)
			}
		})
	}
}

func TestSignAndVerifyFileBytes(t *testing.T) {
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	data := []byte(`{"schema_version":"1.1","project":"mynet_agent"}`)
	sig, err := SignFileBytes(priv, data)
	if err != nil {
		t.Fatalf("SignFileBytes: %v", err)
	}
	if err := VerifyFileBytesSignature(sig, data, []string{pub}); err != nil {
		t.Fatalf("VerifyFileBytesSignature: %v", err)
	}
	if err := VerifyFileBytesSignature(sig, append(data, ' '), []string{pub}); err == nil {
		t.Fatal("expected error for tampered file bytes")
	}
}

func TestVerifyArtifactEmbeddedTrustIsExplicit(t *testing.T) {
	original := TrustedReleasePublicKeys
	t.Cleanup(func() { TrustedReleasePublicKeys = original })
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), testMeta().Filename)
	if err := os.WriteFile(file, []byte("test release"), 0600); err != nil {
		t.Fatal(err)
	}
	m := testMeta()
	meta, err := buildSignMetaFromFile(m.Product, m.Version, m.Platform, m.Arch, file)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := SignArtifact(priv, meta)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"--file", file, "--product", m.Product, "--version", m.Version, "--platform", m.Platform, "--arch", m.Arch, "--sig", sig}
	verify := func() error { return cliVerifyArtifact(append(args, "--pub", "@embedded")) }
	if verify() == nil {
		t.Fatal("untrusted test signer accepted")
	}
	TrustedReleasePublicKeys = nil
	if verify() == nil {
		t.Fatal("empty key list accepted")
	}
	TrustedReleasePublicKeys = []string{pub}
	if cliVerifyArtifact(args) == nil {
		t.Fatal("missing --pub accepted")
	}
	if err := verify(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if verify() == nil {
		t.Fatal("changed artifact accepted")
	}
}
