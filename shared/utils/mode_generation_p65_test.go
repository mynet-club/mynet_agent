package utils

import (
	"os"
	"path/filepath"
	"testing"
)

func TestP65PinModeDetectsAtomicABAReplacement(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	t.Setenv("MYNET_CONFIG_HOME", "")
	path := ModeFilePath()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"mode":"local"}`), 0600); err != nil {
		t.Fatal(err)
	}
	pinned := PinMode()
	if !pinned() {
		t.Fatal("unchanged mode not pinned")
	}
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tmp := path + ".replacement"
	if err := os.WriteFile(tmp, old, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
	if pinned() {
		t.Fatal("atomic A→B→A replacement was not detected")
	}
}
