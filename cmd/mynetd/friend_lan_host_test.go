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

func TestFriendLANRelativeDeadline(t *testing.T) {
	for _, local := range []int64{900, 999, 1000, 1001, 1120} {
		start := time.Unix(local, 0)
		for _, tc := range []struct {
			body    string
			elapsed time.Duration
			want    int64
		}{
			{`{"server_time_ms":1000000,"expires_at":1180}`, 2 * time.Second, local + 180},
			{`{"server_time_ms":1000850,"expires_at":1008}`, time.Second, local + 7},
			{`{"server_time_ms":1000850,"expires_at":1008}`, 7 * time.Second, 0},
			{`{"server_time_ms":1000000,"expires_at":1181}`, 0, 0},
			{`{"server_time_ms":1000000,"expires_at":999}`, 0, 0},
			{`{"server_time_ms":0,"expires_at":1001}`, 0, 0},
			{`{"server_time_ms":1,"expires_at":9223372036854775807}`, 0, 0},
		} {
			got, ok := friendLANDeadline([]byte(tc.body), start, start.Add(tc.elapsed))
			if ok != (tc.want != 0) || ok && got != tc.want {
				t.Fatalf("local=%d body=%s got=%d ok=%v", local, tc.body, got, ok)
			}
		}
	}
	start := time.Unix(1000, 0)
	for body, want := range map[string]bool{`{"expires_at":1180}`: true, `{"expires_at":1181}`: false, `{"expires_at":1000}`: false} {
		if _, ok := friendLANDeadline([]byte(body), start, start); ok != want {
			t.Fatal(body)
		}
	}
}
