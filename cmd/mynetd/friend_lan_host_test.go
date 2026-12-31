package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFriendLANHostReceipts(t *testing.T) {
	dir := t.TempDir()
	stamp := strings.Repeat("a", 64)
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, "friend-lan."+name), []byte(body+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, role := range []string{"ready", "applied"} {
		write(role, stamp)
	}
	if friendLANHostReady(dir, stamp) {
		t.Fatal("legacy receipts accepted")
	}
	write("host-ready", stamp)
	write("host-applied", "stale")
	if friendLANHostReady(dir, stamp) {
		t.Fatal("mixed policy receipts accepted")
	}
	write("host-applied", stamp)
	if !friendLANHostReady(dir, stamp) {
		t.Fatal("host receipts rejected")
	}
	future := time.Now().Add(time.Minute)
	if err := os.Chtimes(filepath.Join(dir, "friend-lan.ready"), future, future); err != nil {
		t.Fatal(err)
	}
	if friendLANHostReady(dir, stamp) {
		t.Fatal("downgrade ignored")
	}
}
