package utils

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenWrtSuiteMigration(t *testing.T) {
	prefix, home := t.TempDir(), t.TempDir()
	check := func(want string) {
		t.Helper()
		if got := openWrtGNBSuiteDir(prefix, home); got != want {
			t.Fatalf("suite = %s, want %s", got, want)
		}
	}
	check("/usr/bin")
	ipk := filepath.Join(home, "driver", "gnb", "bin")
	if err := os.MkdirAll(ipk, 0755); err != nil {
		t.Fatal(err)
	}
	check("/usr/bin") // opkg may leave an empty directory
	helper := filepath.Join(ipk, "gnb_es")
	if err := os.WriteFile(helper, nil, 0755); err != nil {
		t.Fatal(err)
	}
	check(ipk) // even an incomplete managed suite suppresses fallback
	active := filepath.Join(prefix, "active")
	if err := os.WriteFile(active, nil, 0600); err != nil {
		t.Fatal(err)
	}
	check(filepath.Join(prefix, "bin"))
	if err := os.Remove(active); err != nil {
		t.Fatal(err)
	}
	check(ipk)
	if err := os.Remove(helper); err != nil {
		t.Fatal(err)
	}
	check("/usr/bin")
	if err := os.Remove(ipk); err != nil {
		t.Fatal(err)
	}
	check("/usr/bin")
}
