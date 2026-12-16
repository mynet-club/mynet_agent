package tipskb

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

const sampleValidKB = `{
  "version": "v20261216.1",
  "generated_at": "2026-12-16T00:00:00Z",
  "lang": "zh-CN",
  "chunks": [
    {
      "id": "offline-check",
      "title": "离线排障",
      "tags": ["offline", "kb"],
      "body": "离线知识库基线内容。",
      "source": {
        "file": "docs/offline.md",
        "section": "intro"
      }
    }
  ]
}
`

func TestVerifyFileSHA256(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tips-kb.json")
	if err := os.WriteFile(p, []byte(sampleValidKB), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(sampleValidKB))
	want := hex.EncodeToString(sum[:])

	got, err := VerifyFileSHA256(p, want)
	if err != nil {
		t.Fatalf("expected match, got err: %v", err)
	}
	if got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	if _, err := VerifyFileSHA256(p, "0000000000000000000000000000000000000000000000000000000000000000"); err == nil {
		t.Fatalf("expected mismatch error")
	}
}

func TestEnsureBaselineSeedsAndPreservesExactBytes(t *testing.T) {
	prefix := t.TempDir()
	confLocal := filepath.Join(t.TempDir(), "conf", "local")
	bundled := DefaultBundledPath(prefix)
	if err := os.MkdirAll(filepath.Dir(bundled), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundled, []byte(sampleValidKB), 0o644); err != nil {
		t.Fatal(err)
	}

	seeded, err := EnsureBaseline(confLocal, bundled)
	if err != nil {
		t.Fatalf("EnsureBaseline failed: %v", err)
	}
	if !seeded {
		t.Fatalf("expected seeded=true on empty conf/local")
	}

	wantSum := sha256.Sum256([]byte(sampleValidKB))
	wantHex := hex.EncodeToString(wantSum[:])
	if _, err := VerifyFileSHA256(Path(confLocal), wantHex); err != nil {
		t.Fatalf("runtime tips_kb.json should match exact bundled bytes: %v", err)
	}

	// Idempotent second call
	seeded2, err := EnsureBaseline(confLocal, bundled)
	if err != nil {
		t.Fatalf("second EnsureBaseline failed: %v", err)
	}
	if seeded2 {
		t.Fatalf("expected seeded=false when already at same version")
	}
}

func TestEnsureBaselineUpgradesOlderCacheAndRecoversCorrupt(t *testing.T) {
	prefix := t.TempDir()
	confLocal := filepath.Join(t.TempDir(), "conf", "local")
	bundled := DefaultBundledPath(prefix)
	if err := os.MkdirAll(filepath.Dir(bundled), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundled, []byte(sampleValidKB), 0o644); err != nil {
		t.Fatal(err)
	}

	// Corrupt cache
	if err := os.MkdirAll(confLocal, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(Path(confLocal), []byte("{bad json"), 0o600); err != nil {
		t.Fatal(err)
	}
	seeded, err := EnsureBaseline(confLocal, bundled)
	if err != nil || !seeded {
		t.Fatalf("expected recovery from corrupt cache: seeded=%v err=%v", seeded, err)
	}

	// Older cache
	older := `{
  "version": "v20261201.1",
  "generated_at": "2026-12-01T00:00:00Z",
  "lang": "zh-CN",
  "chunks": []
}`
	if err := os.WriteFile(Path(confLocal), []byte(older), 0o600); err != nil {
		t.Fatal(err)
	}
	seeded, err = EnsureBaseline(confLocal, bundled)
	if err != nil || !seeded {
		t.Fatalf("expected upgrade from older cache: seeded=%v err=%v", seeded, err)
	}
	m, err := Load(confLocal)
	if err != nil || m == nil || m.Version != "v20261216.1" {
		t.Fatalf("unexpected loaded manifest: %+v err=%v", m, err)
	}
}
