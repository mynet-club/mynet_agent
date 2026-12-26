//go:build !windows

package mynet

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/config"
	"github.com/mynet-club/mynet_agent/shared/domain"
)

func TestProbeLifecycle(t *testing.T) {
	root := t.TempDir()
	t.Setenv("MYNET_HOME", root)
	store := &config.Store{Root: root}
	if err := store.SaveMode(&domain.ModeFile{Mode: domain.ModeLocal, Active: domain.ActiveTarget{NodeID: "42"}}); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(root, "gnb")
	t.Setenv("MYNET_GNB_BIN", bin)
	features := func(s string) {
		if err := os.WriteFile(bin, []byte("#!/bin/sh\necho 'Features: "+s+"'\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	features("proxy")
	if setProbeEnabled(true) == nil {
		t.Fatal("enabled on unsupported driver")
	}
	features("probe-v1 proxy")
	dir := filepath.Join(root, "conf", "local", "42")
	marker := filepath.Join(dir, "probe.enabled")
	for _, action := range []string{"enable", "status", "apply", "disable"} {
		if rc := cmdPlugin([]string{action, "probe"}); rc != 0 {
			t.Fatal(action, rc)
		}
		_, err := os.Stat(marker)
		if (err == nil) != (action != "disable") {
			t.Fatal(action, err)
		}
	}
}
