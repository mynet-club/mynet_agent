package mynet

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPreserveRefreshIdentity(t *testing.T) {
	dir := t.TempDir()
	sec := filepath.Join(dir, "security")
	if err := os.Mkdir(sec, 0700); err != nil {
		t.Fatal(err)
	}
	pub := strings.Repeat("a", 64)
	if keep, err := preserveRefreshIdentity(dir, "17", pub); err != nil || keep {
		t.Fatal("new projection", err)
	}
	path := filepath.Join(sec, "17.private")
	if err := os.WriteFile(path, make([]byte, 128), 0000); err != nil {
		t.Fatal(err)
	}
	if keep, err := preserveRefreshIdentity(dir, "17", pub); err == nil || keep {
		t.Fatal("missing public key")
	}
	if err := os.WriteFile(filepath.Join(sec, "17.public"), []byte(pub), 0600); err != nil {
		t.Fatal(err)
	}
	if keep, err := preserveRefreshIdentity(dir, "17", pub); err != nil || !keep {
		t.Fatal("existing identity", err)
	}
	if keep, err := preserveRefreshIdentity(dir, "17", strings.Repeat("b", 64)); err == nil || keep {
		t.Fatal("conflicting public key")
	}
}
