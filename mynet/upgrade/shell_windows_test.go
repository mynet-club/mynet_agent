package upgrade

import (
	"os"
	"path/filepath"
	"testing"
)

func TestShellSwapCreatesFreshWindowsFile(t *testing.T) {
	d := t.TempDir()
	s := shellSwap{live: filepath.Join(d, "app.exe"), backup: filepath.Join(d, "old.exe"), stage: filepath.Join(t.TempDir(), "new.exe")}
	for path, value := range map[string]string{s.live: "old", s.stage: "new"} {
		if err := os.WriteFile(path, []byte(value), 0755); err != nil {
			t.Fatal(err)
		}
	}
	// Keep the original file alive so its identity cannot be reused.
	link := s.stage + ".link"
	if err := os.Link(s.stage, link); err != nil {
		t.Fatal(err)
	}
	if err := s.swap(); err != nil {
		t.Fatal(err)
	}
	src, err := os.Stat(link)
	if err != nil {
		t.Fatal(err)
	}
	live, err := os.Stat(s.live)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(live, src) {
		t.Fatal("retained staging ACL")
	}
	if b, err := os.ReadFile(s.live); err != nil || string(b) != "new" {
		t.Fatal(err, string(b))
	}
	if err := s.undo(); err != nil {
		t.Fatal(err)
	}
}

func TestShellRestartPreflightRejectsInvalidSession(t *testing.T) {
	if err := preflightShellRestart(^uint32(0)); err == nil {
		t.Fatal("accepted invalid Windows session")
	}
}
