package nodes

import (
	"errors"
	"sync/atomic"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/creds"
)

func setTestIdentity(t *testing.T, home, userID, tenantID string) {
	t.Helper()
	t.Setenv("MYNET_HOME", home)
	if err := creds.SaveCredential(&creds.Credential{
		UserID:   userID,
		TenantID: tenantID,
		Token:    "tok-" + userID + "-" + tenantID,
	}); err != nil {
		t.Fatalf("save credential: %v", err)
	}
}

func TestNodeNamesIsolatedByAccountAndTenant(t *testing.T) {
	home := t.TempDir()
	setTestIdentity(t, home, "u-1", "t-1")

	if _, err := RefreshNames(func([]string) (map[string]any, error) {
		return map[string]any{
			"nodes": []any{
				map[string]any{"node_id": "101", "node_name": "Alpha-Node"},
			},
		}, nil
	}); err != nil {
		t.Fatalf("refresh u-1/t-1: %v", err)
	}

	// Switch tenant under same account: must not leak t-1 names.
	setTestIdentity(t, home, "u-1", "t-2")
	gotT2 := Names("101", func([]string) (map[string]any, error) {
		return nil, errors.New("offline")
	})
	if len(gotT2) != 0 {
		t.Fatalf("tenant t-2 inherited t-1 node names: %+v", gotT2)
	}

	// Switch account: must not leak u-1 names and must not inherit u-1 cooldown.
	setTestIdentity(t, home, "u-2", "t-1")
	var u2Calls atomic.Int32
	gotU2 := Names("202", func([]string) (map[string]any, error) {
		u2Calls.Add(1)
		return map[string]any{
			"nodes": []any{
				map[string]any{"node_id": "202", "node_name": "Beta-Node"},
			},
		}, nil
	})
	if u2Calls.Load() != 1 || gotU2["202"] != "Beta-Node" || gotU2["101"] != "" {
		t.Fatalf("unexpected u-2 cache state: calls=%d names=%+v", u2Calls.Load(), gotU2)
	}

	// Switching back to u-1/t-1 still has its own isolated cache.
	setTestIdentity(t, home, "u-1", "t-1")
	gotU1 := Names("101", func([]string) (map[string]any, error) {
		t.Fatal("u-1/t-1 cache should still be warm")
		return nil, nil
	})
	if gotU1["101"] != "Alpha-Node" || gotU1["202"] != "" {
		t.Fatalf("u-1/t-1 cache polluted: %+v", gotU1)
	}
}

func TestNodeNamesCooldownScopedPerIdentity(t *testing.T) {
	home := t.TempDir()
	setTestIdentity(t, home, "u-cool-a", "t-a")

	var callsA, callsB atomic.Int32
	_ = Names("1", func([]string) (map[string]any, error) {
		callsA.Add(1)
		return nil, errors.New("network down")
	})
	// Second immediate call under same identity hits cooldown.
	_ = Names("1", func([]string) (map[string]any, error) {
		callsA.Add(1)
		return nil, errors.New("network down")
	})
	if callsA.Load() != 1 {
		t.Fatalf("expected cooldown to suppress second call for u-cool-a, got %d", callsA.Load())
	}

	// Switching identity must NOT be blocked by u-cool-a's cooldown.
	setTestIdentity(t, home, "u-cool-b", "t-b")
	_ = Names("2", func([]string) (map[string]any, error) {
		callsB.Add(1)
		return map[string]any{"nodes": []any{map[string]any{"node_id": "2", "node_name": "B2"}}}, nil
	})
	if callsB.Load() != 1 {
		t.Fatalf("expected u-cool-b to bypass u-cool-a cooldown, got %d calls", callsB.Load())
	}
}

func TestCloudDropsCacheWriteIfIdentityChangedInFlight(t *testing.T) {
	home := t.TempDir()
	setTestIdentity(t, home, "u-old", "t-old")

	_, err := Cloud(func([]string) (map[string]any, error) {
		// Identity switches while cloud query is in flight.
		setTestIdentity(t, home, "u-new", "t-new")
		return map[string]any{
			"nodes": []any{
				map[string]any{"node_id": "999", "node_name": "Old-Secret-Name"},
			},
		}, nil
	})
	if !errors.Is(err, creds.ErrAccountChanged) {
		t.Fatalf("expected identity rejection: %v", err)
	}

	if got := loadNodeNamesFor(currentNameScope()); len(got) != 0 {
		t.Fatalf("stale in-flight cloud response polluted new identity cache: %+v", got)
	}
}
