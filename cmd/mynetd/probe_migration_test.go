//go:build !openwrt && (windows || (darwin && !ios) || (linux && !android))

package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/mynet-club/mynet_agent/mynetd/commands"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/tunnelstate"
)

func TestMigrateRunningProbe(t *testing.T) {
	root := t.TempDir()
	t.Setenv("MYNET_HOME", root)
	t.Setenv("MYNET_CONFIG_HOME", "")
	t.Setenv("MYNET_DATA_HOME", "")
	t.Setenv("MYNET_PROBE_POLICY", "")
	mode, err := domain.NewModeFile(domain.ModeLocal, domain.ActiveTarget{NodeID: "42", Driver: domain.DriverTypeGNB})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := domain.EncodePretty(mode)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "conf")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mode.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	run := func(argv []string) (any, error) {
		calls++
		if !slices.Equal(argv, []string{"service", "migrate-probe", "gnb"}) ||
			commands.ExecTimeoutFor(argv) != commands.ExecTimeoutFor([]string{"service", "reload", "gnb"}) {
			t.Fatalf("unexpected migration command or timeout %v", argv)
		}
		dir := filepath.Join(root, "conf", "local", "42")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		return nil, os.WriteFile(filepath.Join(dir, "probe.enabled"), []byte("probe-v1+native\n"), 0600)
	}
	exclusive := func(fn func() error) bool {
		if err := fn(); err != nil {
			t.Fatal(err)
		}
		return true
	}
	migrateRunningProbe(exclusive, run)
	if err := tunnelstate.MarkWant(true, "gnb"); err != nil {
		t.Fatal(err)
	}
	migrateRunningProbe(func(func() error) bool { return false }, run)
	if calls != 0 {
		t.Fatal("migrated stopped or busy tunnel")
	}
	migrateRunningProbe(exclusive, run)
	migrateRunningProbe(exclusive, run)
	if calls != 1 {
		t.Fatalf("got %d migration calls, want 1", calls)
	}
}
