package mynet

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/config"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

func TestP65ApplyOnlineRejectsStaleBundleWithoutModeMutation(t *testing.T) {
	for _, dry := range []bool{false, true} {
		t.Run(map[bool]string{false: "apply", true: "dry"}[dry], func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("MYNET_HOME", home)
			t.Setenv("MYNET_DATA_HOME", "")
			t.Setenv("MYNET_CONFIG_HOME", "")
			src := filepath.Join(home, "conf", "online", "tenant")
			if err := os.MkdirAll(src, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(utils.VarDir(), 0700); err != nil {
				t.Fatal(err)
			}
			mode := &domain.ModeFile{Schema: 2, Mode: domain.ModeOnline, Active: domain.ActiveTarget{TenantID: "tenant", NodeID: "current-node"}}
			store := &config.Store{}
			if err := store.SaveMode(mode); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(utils.ModeFilePath())
			if err != nil {
				t.Fatal(err)
			}
			bundle := `{"schema_version":2,"generation":"stale-generation","checksum":"fixture","generated_at":"2026-01-01T00:00:00Z","driver":"gnb","node":{"id":"stale-node"},"network":{},"gnb":{"identity":{"node_id":"stale-node"}}}`
			if err := os.WriteFile(filepath.Join(utils.VarDir(), "bundle.json"), []byte(bundle), 0600); err != nil {
				t.Fatal(err)
			}
			err = applyOnline(store, src, mode, dry)
			if err == nil || !strings.Contains(err.Error(), "bundle identity mismatch") {
				t.Fatalf("error=%v; want exact stale bundle identity mismatch", err)
			}
			if mode.Active.NodeID != "current-node" {
				t.Fatalf("in-memory mode mutated: %q", mode.Active.NodeID)
			}
			after, err := os.ReadFile(utils.ModeFilePath())
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatalf("saved mode changed: before=%s after=%s", before, after)
			}
		})
	}
}
