package upgrade

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func buildTestTarGz(t *testing.T, files map[string]string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o755,
			Size: int64(len(body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func TestInstallWith_EnforcesEd25519SignatureAndWritesWatchdog(t *testing.T) {
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	archiveBytes, sum := buildTestTarGz(t, map[string]string{
		"bin/utcd": "#!/bin/sh\necho utcd v0.5.1\n",
	})
	filename := "utc_linux_amd64_v0.5.1.tgz"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(archiveBytes)
	}))
	defer srv.Close()

	sig, err := SignArtifact(priv, ArtifactSignMeta{
		Product:  "utc",
		Version:  "v0.5.1",
		Platform: "linux",
		Arch:     "amd64",
		Filename: filename,
		Size:     int64(len(archiveBytes)),
		SHA256:   sum,
	})
	if err != nil {
		t.Fatal(err)
	}

	binDir := t.TempDir()
	stateDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(binDir, "utcd"), []byte("#!/bin/sh\necho utcd v0.5.0\n"), 0o755)

	art := Artifact{
		Component: ComponentUTC,
		Product:   "utc",
		Version:   "v0.5.1",
		URL:       srv.URL + "/" + filename,
		Filename:  filename,
		Size:      int64(len(archiveBytes)),
		Checksum:  sum,
		Signature: sig,
		Platform:  "linux/amd64",
		Kind:      "archive",
	}

	// 1. 拒绝缺失签名
	unsigned := art
	unsigned.Signature = ""
	if err := InstallWith(unsigned, InstallOptions{
		BinDir:            binDir,
		RequireSignature:  true,
		TrustedPublicKeys: []string{pub},
	}); err == nil {
		t.Fatal("expected unsigned artifact to be rejected when RequireSignature=true")
	}

	// 2. 拒绝篡改签名
	badSig := art
	badSig.Signature = sig[:len(sig)-4] + "AAAA"
	if err := InstallWith(badSig, InstallOptions{
		BinDir:            binDir,
		RequireSignature:  true,
		TrustedPublicKeys: []string{pub},
	}); err == nil {
		t.Fatal("expected tampered signature to be rejected")
	}

	// 3. 合法签名：安装成功并写 upgrade_pending.json
	if err := InstallWith(art, InstallOptions{
		BinDir:            binDir,
		StateDir:          stateDir,
		FromVersion:       "v0.5.0",
		RequireSignature:  true,
		TrustedPublicKeys: []string{pub},
		RemoveBackup:      true,
	}); err != nil {
		t.Fatalf("InstallWith valid signed utc artifact failed: %v", err)
	}

	pending, err := LoadPending(stateDir)
	if err != nil || pending == nil || pending.ToVersion != "v0.5.1" || pending.Component != ComponentUTC {
		t.Fatalf("expected pending watchdog record for utc v0.5.1, got %+v err=%v", pending, err)
	}
}
