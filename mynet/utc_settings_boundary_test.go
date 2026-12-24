//go:build linux || darwin

package mynet

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/mynet-club/mynet_agent/mynet/utc/provision"
)

func TestActiveEmbeddedUTCContextRejectsReclaimedModeAndCanceledContext(t *testing.T) {
	_, _, change := runtimeFixture(t)
	modePath := filepath.Join(os.Getenv("MYNET_HOME"), "conf", "mode.json")
	replaceModeAtomically := func() {
		t.Helper()
		raw, err := os.ReadFile(modePath)
		if err != nil {
			t.Fatal(err)
		}
		file, err := os.CreateTemp(filepath.Dir(modePath), ".mode-boundary-*")
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Chmod(0o600); err != nil {
			_ = file.Close()
			t.Fatal(err)
		}
		if _, err := file.Write(raw); err != nil {
			_ = file.Close()
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(file.Name(), modePath); err != nil {
			_ = os.Remove(file.Name())
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	old, err := ActiveEmbeddedUTCContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	change("b", "tenant", "43", "fixture-b")
	change("a", "tenant", "42", "fixture")
	replaceModeAtomically()
	if old.Current() {
		t.Fatal("A→B→A mode replacement revived an old UTC context")
	}
	err = old.ApplySettings(UTCSettingsChange{Tenant: old.Tenant, Node: old.Node, Account: old.Account, Peer: "99", Enabled: true})
	if !errors.Is(err, provision.ErrAccount) {
		t.Fatalf("stale settings context was accepted after A→B→A: %v", err)
	}

	liveCtx, stop := context.WithCancel(context.Background())
	live, err := ActiveEmbeddedUTCContext(liveCtx)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	if live.Current() {
		t.Fatal("canceled host task retained a current UTC context")
	}
	err = live.ApplySettings(UTCSettingsChange{Tenant: live.Tenant, Node: live.Node, Account: live.Account, Peer: "99", Enabled: true})
	if !errors.Is(err, provision.ErrAccount) {
		t.Fatalf("settings were accepted after host task cancellation: %v", err)
	}
}
