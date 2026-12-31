package endpoint

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testManifest = "1111111111111111111111111111111111111111111111111111111111111111"

func writeProjection(t *testing.T, rows ...string) string {
	t.Helper()
	header := "utc-v2 mynet-prod nodeTest 1000 7 00112233445566778899aabbccddeeff 12345 3"
	body := header + "\n"
	for _, row := range rows {
		body += row + "\n"
	}
	path := filepath.Join(t.TempDir(), "utc.conf")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writePairState(t *testing.T, pairID, pairGen, expiresAt uint64) string {
	t.Helper()
	stateDir := t.TempDir()
	pairDir := filepath.Join(stateDir, "pairs", fmt.Sprintf("%d-b", pairID))
	if err := os.MkdirAll(pairDir, 0o700); err != nil {
		t.Fatal(err)
	}
	lease := fmt.Sprintf(`{"pair_id":%d,"pair_gen":%d,"expires_at":%d,"manifest":"%s"}`,
		pairID, pairGen, expiresAt, testManifest)
	for _, name := range []string{"lease-a-to-b.json", "lease-b-to-a.json"} {
		if err := os.WriteFile(filepath.Join(pairDir, name), []byte(lease), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bridge := fmt.Sprintf("bridge_up=1\npair_id=%d\npair_gen=%d\nexpires_at=%d\nupdated_at=1800000000\npid=%d\n",
		pairID, pairGen, expiresAt, os.Getpid())
	if err := os.WriteFile(filepath.Join(pairDir, "bridge.status"), []byte(bridge), 0o600); err != nil {
		t.Fatal(err)
	}
	return stateDir
}

func adRow(peerID, pairID uint64) string {
	return fmt.Sprintf("peer %d %d 5 2 1 1 1900000000 4 00000000000000000000ffff7f000001 19710 0 %s",
		peerID, pairID, testManifest)
}

func directRow(peerID, pairID uint64) string {
	return fmt.Sprintf("peer %d %d 5 0 1 1 0 0 00000000000000000000000000000000 0 0 %s",
		peerID, pairID, testManifest)
}

func TestPairViewTCPWhenBridgeAndLeaseHealthy(t *testing.T) {
	home := t.TempDir()
	stateDir := writePairState(t, 3000, 5, 1900000000)
	conf := writeProjection(t, adRow(2000, 3000))
	store, _ := LoadPairIntents(home)
	if _, err := store.Set(2000, true, 100); err != nil {
		t.Fatal(err)
	}

	views, err := BuildPairViews(stateDir, conf, home, 1800000000)
	if err != nil {
		t.Fatal(err)
	}
	if len(views) != 1 {
		t.Fatalf("want 1 view, got %d", len(views))
	}
	v := views[0]
	if v.State != PairStateTCP || v.IntentState != "active" || !v.BridgeUp || !v.LeaseValid || v.Mode != 2 {
		t.Fatalf("unexpected tcp view: %+v", v)
	}
}

func TestPairViewPendingAndRejectedWithoutProjection(t *testing.T) {
	home := t.TempDir()
	stateDir := writePairState(t, 3000, 5, 1900000000)
	conf := writeProjection(t, adRow(2000, 3000))
	store, _ := LoadPairIntents(home)
	if _, err := store.Set(2001, true, 100); err != nil {
		t.Fatal(err)
	}

	views, err := BuildPairViews(stateDir, conf, home, 1800000000)
	if err != nil {
		t.Fatal(err)
	}
	var pending *PairView
	for i := range views {
		if views[i].PeerID == 2001 {
			pending = &views[i]
		}
	}
	if pending == nil || pending.State != PairStatePending || pending.Reason != "waiting_cloud" {
		t.Fatalf("pending view wrong: %+v", views)
	}

	if _, err := store.SetResult(2001, PairResultRejected, "remote_not_enabled", 101); err != nil {
		t.Fatal(err)
	}
	views, err = BuildPairViews(stateDir, conf, home, 1800000000)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range views {
		if v.PeerID == 2001 {
			if v.State != PairStateRejected || v.Reason != "remote_not_enabled" {
				t.Fatalf("rejected view wrong: %+v", v)
			}
			return
		}
	}
	t.Fatal("rejected view missing")
}

func TestPairViewRevokingWhenIntentOffButProjectionStale(t *testing.T) {
	home := t.TempDir()
	stateDir := writePairState(t, 3000, 5, 1900000000)
	conf := writeProjection(t, adRow(2000, 3000))
	store, _ := LoadPairIntents(home)
	if _, err := store.Set(2000, true, 100); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Set(2000, false, 101); err != nil {
		t.Fatal(err)
	}

	views, err := BuildPairViews(stateDir, conf, home, 1800000000)
	if err != nil {
		t.Fatal(err)
	}
	if len(views) != 1 || views[0].State != PairStateRevoking {
		t.Fatalf("want revoking, got %+v", views)
	}
}

func TestPairViewDegradedOnExpiredLease(t *testing.T) {
	home := t.TempDir()
	stateDir := writePairState(t, 3000, 5, 1900000000)
	conf := writeProjection(t, adRow(2000, 3000))
	store, _ := LoadPairIntents(home)
	if _, err := store.Set(2000, true, 100); err != nil {
		t.Fatal(err)
	}

	// now > lease expiry: the pair exists but must not be reported as usable.
	views, err := BuildPairViews(stateDir, conf, home, 2000000000)
	if err != nil {
		t.Fatal(err)
	}
	if len(views) != 1 || views[0].State != PairStateDegraded || views[0].Reason != "lease_expired" {
		t.Fatalf("want degraded/lease_expired, got %+v", views)
	}
}

func TestPairViewFallbackForDirectProjection(t *testing.T) {
	home := t.TempDir()
	stateDir := writePairState(t, 3000, 5, 1900000000)
	conf := writeProjection(t, directRow(2002, 3001))
	views, err := BuildPairViews(stateDir, conf, home, 1800000000)
	if err != nil {
		t.Fatal(err)
	}
	if len(views) != 1 || views[0].PeerID != 2002 || views[0].State != PairStateFallback {
		t.Fatalf("want fallback view, got %+v", views)
	}
}

func TestPairViewSkipsEmptyProjectionAndNoIntent(t *testing.T) {
	views, err := BuildPairViews(t.TempDir(), filepath.Join(t.TempDir(), "missing.conf"), t.TempDir(), 1800000000)
	if err != nil {
		t.Fatal(err)
	}
	if len(views) != 0 {
		t.Fatalf("want no views, got %+v", views)
	}
}

func TestPairViewRejectsNonCanonicalProjection(t *testing.T) {
	home := t.TempDir()
	conf := writeProjection(t, strings.Replace(adRow(2000, 3000), " 19710 ", " 0 ", 1))
	if _, err := BuildPairViews(t.TempDir(), conf, home, 1800000000); err == nil {
		t.Fatal("non-canonical A-D projection must be rejected")
	}
}

func TestPairViewFallbackReportsRealReasonWhenDirectWithPairID(t *testing.T) {
	home := t.TempDir()
	store, _ := LoadPairIntents(home)
	if _, err := store.Set(2000, true, 100); err != nil {
		t.Fatal(err)
	}
	conf := writeProjection(t, directRow(2000, 3000))

	// Case 1: lease expired -> lease_expired (not waiting_projection)
	stateExpired := writePairState(t, 3000, 5, 1700000000)
	views, err := BuildPairViews(stateExpired, conf, home, 1800000000)
	if err != nil || len(views) != 1 || views[0].State != PairStateFallback || views[0].Reason != "lease_expired" {
		t.Fatalf("expired direct view wrong: err=%v views=%+v", err, views)
	}

	// Case 2: lease valid, bridge down -> bridge_down
	stateBridgeDown := writePairState(t, 3000, 5, 1900000000)
	bridgePath := filepath.Join(stateBridgeDown, "pairs", "3000-b", "bridge.status")
	if err := os.WriteFile(bridgePath, []byte("bridge_up=0\npair_id=3000\npair_gen=5\nexpires_at=1900000000\nupdated_at=1800000000\npid=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	views, err = BuildPairViews(stateBridgeDown, conf, home, 1800000000)
	if err != nil || len(views) != 1 || views[0].State != PairStateFallback || views[0].Reason != "bridge_down" {
		t.Fatalf("bridge_down direct view wrong: err=%v views=%+v", err, views)
	}

	// Case 3: lease valid AND bridge up, still mode=0 -> waiting_projection
	stateHealthy := writePairState(t, 3000, 5, 1900000000)
	views, err = BuildPairViews(stateHealthy, conf, home, 1800000000)
	if err != nil || len(views) != 1 || views[0].State != PairStateFallback || views[0].Reason != "waiting_projection" {
		t.Fatalf("healthy direct view wrong: err=%v views=%+v", err, views)
	}
}

func TestPairViewRejectsEarlierBridgeGeneration(t *testing.T) {
	home := t.TempDir()
	dir := writePairState(t, 3000, 4, 1900000000)
	views, err := BuildPairViews(dir, writeProjection(t, adRow(2000, 3000)), home, 1800000000)
	if err != nil || len(views) != 1 || views[0].BridgeUp || views[0].LeaseValid || views[0].State == PairStateTCP || views[0].LocalID != 1000 {
		t.Fatalf("stale bridge or missing observer: %+v %v", views, err)
	}
}

func TestPairViewReboundUsesExactInstalledLeaseAndLiveBridge(t *testing.T) {
	for _, tc := range []struct {
		name                               string
		gen, bridgeGen, source, expiration uint64
		manifest                           string
		wantTCP                            bool
	}{
		{"reexport", 4, 4, 2000, 1900000000, testManifest, true},
		{"different peer", 4, 4, 2001, 1900000000, testManifest, false},
		{"different digest", 4, 4, 2000, 1900000000, strings.Repeat("2", 64), false},
		{"different window", 4, 4, 2000, 1900000001, testManifest, false},
		{"stale bridge", 4, 3, 2000, 1900000000, testManifest, false},
		{"bridge echoes projection", 4, 5, 2000, 1900000000, testManifest, false},
		{"stale projection", 6, 6, 2000, 1900000000, testManifest, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			state := writePairState(t, 3000, tc.bridgeGen, tc.expiration)
			conf := writeProjection(t, adRow(2000, 3000))
			body := fmt.Sprintf(`{"pair_id":3000,"pair_gen":%d,"source_transport_id":"%d","target_peer_id":1000,"expires_at":%d,"manifest":"%s"}`, tc.gen, tc.source, tc.expiration, tc.manifest)
			for _, f := range []string{"lease-a-to-b.json", "lease-b-to-a.json"} {
				if err := os.WriteFile(filepath.Join(state, "pairs", "3000-b", f), []byte(body), 0600); err != nil {
					t.Fatal(err)
				}
			}
			views, err := BuildPairViews(state, conf, home, 1800000000)
			if err != nil || len(views) != 1 || (views[0].State == PairStateTCP) != tc.wantTCP || views[0].PairGen != 5 {
				t.Fatalf("unexpected pair: %+v, err %v", views, err)
			}
		})
	}
}

func TestPassiveBridges(t *testing.T) {
	dir := writePairState(t, 11, 5, 1900000000)
	for _, name := range []string{"lease-a-to-b.json", "lease-b-to-a.json"} {
		path := filepath.Join(dir, "pairs", "11-b", name)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, append([]byte(`{"source_transport_id":"1000","target_peer_id":2000,`), raw[1:]...), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		local, peer, pair, now uint64
		want                   int
	}{
		{1000, 2000, 0, 1800000000, 1}, {2000, 1000, 11, 1800000000, 1},
		{3000, 2000, 11, 1800000000, 0}, {1000, 2000, 12, 1800000000, 0},
		{1000, 2000, 11, 1900000000, 0}, {1000, 3000, 0, 1800000000, 0},
	} {
		got := PassiveBridges(dir, tc.local, tc.now, os.Getpid(), map[uint64]uint64{tc.peer: tc.pair})
		if len(got) != tc.want || len(got) > 0 && (got[0].State != "bridge" || got[0].Mode != 0 || got[0].PeerID != tc.peer || !got[0].LeaseValid || !got[0].BridgeUp) {
			t.Fatalf("%+v got %+v", tc, got)
		}
	}
	if len(PassiveBridges(dir, 2000, 1800000000, os.Getpid()+1, map[uint64]uint64{1000: 11})) != 0 {
		t.Fatal("accepted a different utcd process")
	}
	if err := os.Remove(filepath.Join(dir, "pairs", "11-b", "bridge.status")); err != nil {
		t.Fatal(err)
	}
	if len(PassiveBridges(dir, 2000, 1800000000, os.Getpid(), map[uint64]uint64{1000: 11})) != 0 {
		t.Fatal("lease alone reported as live")
	}
}
