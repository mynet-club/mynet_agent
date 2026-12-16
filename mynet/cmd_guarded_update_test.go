package mynet

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGuardedIdentityEvidence(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "security"), 0700); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(dir, "security", "17")
	if _, _, err := identityEvidence(dir, "17"); err == nil {
		t.Fatal("no identity")
	}
	// An unreadable synthetic placeholder verifies that only metadata is needed.
	if err := os.WriteFile(base+".private", make([]byte, 128), 0000); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(base+".public", []byte(strings.Repeat("ab", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	pub, store, err := identityEvidence(dir, "17")
	if err != nil || len(pub) != 64 || len(store) != 64 {
		t.Fatal(err)
	}
	p := updateEvidence{Node: "17", Public: pub, Storage: store, Version: "1", Target: "2"}
	digest := planDigest(p, "a")
	if digest == planDigest(p, "b") {
		t.Fatal("artifact not bound")
	}
	p.Node = "18"
	if digest == planDigest(p, "a") {
		t.Fatal("identity not bound")
	}
}
