package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOrdinaryConfFingerprintChanges(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "ed25519"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ed25519", "2.public"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "ordinary.conf")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("index 198.51.100.8 9016\npeer 2\n")
	a := driverConfFingerprintOf(dir)
	write("index 198.51.100.8 9016\npeer 3\n")
	b := driverConfFingerprintOf(dir)
	if a == "" || b == "" || a == b {
		t.Fatalf("changed list did not change fingerprint: %q %q", a, b)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if c := driverConfFingerprintOf(dir); c == b {
		t.Fatal("removal did not change fingerprint")
	}
}
