package endpoint

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeLeaseJSON(t *testing.T, path string, pairID, pairGen, expiresAt uint64, manifest string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(
		`{"version":1,"pair_id":%d,"pair_gen":%d,"expires_at":%d,"manifest":"%s"}`,
		pairID, pairGen, expiresAt, manifest,
	)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeBridgeStatus(t *testing.T, path string, bridgeUp int, pairID, pairGen, expiresAt, updatedAt uint64, pid int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(
		"bridge_up=%d\npair_id=%d\npair_gen=%d\nexpires_at=%d\nupdated_at=%d\npid=%d\n",
		bridgeUp, pairID, pairGen, expiresAt, updatedAt, pid,
	)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSyncUTCConfFromStateDirAdvancesPairGenAndPreservesOtherPeers(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	utcConf := filepath.Join(root, "utc.conf")

	oldManifest := strings.Repeat("a", 64)
	newManifest := strings.Repeat("b", 64)
	otherManifest := strings.Repeat("c", 64)

	otherPeerLine := "peer 9999999999999999 5708783663303928 5 1 1795474245 4 7f000001000000000000000000000000 19002 0 " + otherManifest
	initial := strings.Join([]string{
		"utc-v1 mynet-prod node182 8283289760467957 10",
		"peer 3722810996882027 3470419108809137 5 1 1795474245 4 7f000001000000000000000000000000 19001 0 " + oldManifest,
		otherPeerLine,
	}, "\n") + "\n"
	if err := os.WriteFile(utcConf, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	// utcd installed pair_gen=6 with a-to-b expiring slightly earlier than b-to-a
	pairDir := filepath.Join(stateDir, "pairs", "3470419108809137-a")
	writeLeaseJSON(t, filepath.Join(pairDir, "lease-a-to-b.json"), 3470419108809137, 6, 1795560645, newManifest)
	writeLeaseJSON(t, filepath.Join(pairDir, "lease-b-to-a.json"), 3470419108809137, 6, 1795560700, newManifest)

	updated, newGen, err := SyncUTCConfFromStateDir(stateDir, utcConf)
	if err != nil {
		t.Fatalf("SyncUTCConfFromStateDir error: %v", err)
	}
	if updated != 1 || newGen != 11 {
		t.Fatalf("got updated=%d newGen=%d, want updated=1 newGen=11", updated, newGen)
	}

	gotBytes, err := os.ReadFile(utcConf)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"utc-v1 mynet-prod node182 8283289760467957 11",
		"peer 3722810996882027 3470419108809137 6 1 1795560645 4 7f000001000000000000000000000000 19001 0 " + newManifest,
		otherPeerLine,
	}, "\n") + "\n"
	if string(gotBytes) != want {
		t.Fatalf("utc.conf mismatch:\ngot:\n%s\nwant:\n%s", string(gotBytes), want)
	}

	// Idempotent second pass: no write, config_gen unchanged
	updated, newGen, err = SyncUTCConfFromStateDir(stateDir, utcConf)
	if err != nil {
		t.Fatalf("second sync error: %v", err)
	}
	if updated != 0 || newGen != 11 {
		t.Fatalf("second sync got updated=%d newGen=%d, want 0 and 11", updated, newGen)
	}

	// Older lease must never rewind pair_gen
	writeLeaseJSON(t, filepath.Join(pairDir, "lease-a-to-b.json"), 3470419108809137, 4, 1795400000, oldManifest)
	writeLeaseJSON(t, filepath.Join(pairDir, "lease-b-to-a.json"), 3470419108809137, 4, 1795400000, oldManifest)
	updated, newGen, err = SyncUTCConfFromStateDir(stateDir, utcConf)
	if err != nil {
		t.Fatalf("rewind check error: %v", err)
	}
	if updated != 0 || newGen != 11 {
		t.Fatalf("older lease rewound utc.conf: updated=%d newGen=%d", updated, newGen)
	}
}

func TestResolveBinaryPrefersEnvAndFallback(t *testing.T) {
	dir := t.TempDir()
	fakeBin := filepath.Join(dir, "utcd")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("MYNET_UTCD_BIN", fakeBin)
	if got := ResolveBinary(filepath.Join(dir, "missing")); got != fakeBin {
		t.Fatalf("ResolveBinary with MYNET_UTCD_BIN = %q, want %q", got, fakeBin)
	}

	t.Setenv("MYNET_UTCD_BIN", "")
	if got := ResolveBinary(dir); got != fakeBin {
		t.Fatalf("ResolveBinary with prefixBinDir = %q, want %q", got, fakeBin)
	}
}

func TestSyncUTCConfFromStateDirSupportsV2Format(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	utcConf := filepath.Join(root, "utc.conf")

	manifest := strings.Repeat("1", 64)
	initial := strings.Join([]string{
		"utc-v2 mynet-prod nodeHome 8283289760467957 6 92bdba3eb158a4a10f86df189a8bb38e 15903 3",
		"peer 3722810996882027 3470419108809137 5 2 1 1 1795474245 4 00000000000000000000ffff7f000001 19711 0 " + manifest,
	}, "\n") + "\n"
	if err := os.WriteFile(utcConf, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	pairDir := filepath.Join(stateDir, "pairs", "3470419108809137-b")
	writeLeaseJSON(t, filepath.Join(pairDir, "lease-a-to-b.json"), 3470419108809137, 6, 1795560645, manifest)
	writeLeaseJSON(t, filepath.Join(pairDir, "lease-b-to-a.json"), 3470419108809137, 6, 1795560645, manifest)

	updated, newGen, err := SyncUTCConfFromStateDir(stateDir, utcConf)
	if err != nil {
		t.Fatalf("v2 sync error: %v", err)
	}
	if updated != 1 || newGen != 7 {
		t.Fatalf("got updated=%d newGen=%d, want 1 and 7", updated, newGen)
	}

	gotBytes, err := os.ReadFile(utcConf)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"utc-v2 mynet-prod nodeHome 8283289760467957 7 92bdba3eb158a4a10f86df189a8bb38e 15903 3",
		"peer 3722810996882027 3470419108809137 6 2 1 1 1795560645 4 00000000000000000000ffff7f000001 19711 0 " + manifest,
	}, "\n") + "\n"
	if string(gotBytes) != want {
		t.Fatalf("utc-v2 mismatch:\ngot:\n%s\nwant:\n%s", string(gotBytes), want)
	}
}

func TestResolveUTCDConfigPathCanonicalAndLegacyFallback(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_UTC_CONFIG", "")

	legacy := filepath.Join(home, "utc", "utcd.conf")
	if err := os.MkdirAll(filepath.Dir(legacy), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, []byte("config_version=3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ResolveUTCDConfigPath(home); got != legacy {
		t.Fatalf("legacy fallback = %q, want %q", got, legacy)
	}

	canonical := filepath.Join(home, "conf", "utc", "utcd.conf")
	if err := os.MkdirAll(filepath.Dir(canonical), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(canonical, []byte("config_version=3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ResolveUTCDConfigPath(home); got != canonical {
		t.Fatalf("canonical path = %q, want %q", got, canonical)
	}
}

func TestReconcileUTCConfFailOpenDebounceAndRecoveryV2(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	utcConf := filepath.Join(root, "utc.conf")
	utcdConf := filepath.Join(root, "utcd.conf")

	const pairID uint64 = 3470419108809137
	const nowUnix uint64 = 1795500000
	const leaseExp uint64 = 1795586400
	manifest := strings.Repeat("1", 64)

	utcdBody := strings.Join([]string{
		"config_version=3",
		"state_dir=" + stateDir,
		"peer.n178.pair_id=3470419108809137",
		"peer.n178.udp_bind=127.0.0.1:19711",
	}, "\n") + "\n"
	if err := os.WriteFile(utcdConf, []byte(utcdBody), 0o600); err != nil {
		t.Fatal(err)
	}

	initial := strings.Join([]string{
		"utc-v2 mynet-prod nodeHome 8283289760467957 6 92bdba3eb158a4a10f86df189a8bb38e 15903 3",
		"peer 3722810996882027 3470419108809137 5 2 1 1 1795586400 4 00000000000000000000ffff7f000001 19711 0 " + manifest,
	}, "\n") + "\n"
	if err := os.WriteFile(utcConf, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	pairDir := filepath.Join(stateDir, "pairs", "3470419108809137-b")
	writeLeaseJSON(t, filepath.Join(pairDir, "lease-a-to-b.json"), pairID, 5, leaseExp, manifest)
	writeLeaseJSON(t, filepath.Join(pairDir, "lease-b-to-a.json"), pairID, 5, leaseExp, manifest)
	writeBridgeStatus(t, filepath.Join(pairDir, "bridge.status"), 0, pairID, 5, leaseExp, nowUnix, 12345)

	enabled := true
	state := NewReconcileState()
	opts := ReconcileOptions{
		StateDir:          stateDir,
		UTCConfPath:       utcConf,
		UTCDConfPath:      utcdConf,
		NowUnix:           nowUnix,
		UserEnabled:       &enabled,
		DownDebounceTicks: 2,
		ProcessAliveFn:    func(pid int) bool { return pid == 12345 },
	}

	// Tick 1 with bridge_up=0: held by debounce (no flap on transient reconnect)
	updated, gen, err := ReconcileUTCConf(opts, state)
	if err != nil {
		t.Fatalf("tick 1 error: %v", err)
	}
	if updated != 0 || gen != 6 {
		t.Fatalf("tick 1 should debounce: got updated=%d gen=%d", updated, gen)
	}

	// Tick 2 with bridge_up=0: falls back to mode=0 DIRECT UDP, bumping pair_gen 5->6 and config_gen 6->7
	updated, gen, err = ReconcileUTCConf(opts, state)
	if err != nil {
		t.Fatalf("tick 2 error: %v", err)
	}
	if updated != 1 || gen != 7 {
		t.Fatalf("tick 2 should fall back: got updated=%d gen=%d", updated, gen)
	}
	gotBytes, _ := os.ReadFile(utcConf)
	wantDirect := strings.Join([]string{
		"utc-v2 mynet-prod nodeHome 8283289760467957 7 92bdba3eb158a4a10f86df189a8bb38e 15903 3",
		"peer 3722810996882027 3470419108809137 6 0 1 1 0 0 00000000000000000000000000000000 0 0 " + manifest,
	}, "\n") + "\n"
	if string(gotBytes) != wantDirect {
		t.Fatalf("direct fallback mismatch:\ngot:\n%s\nwant:\n%s", string(gotBytes), wantDirect)
	}

	// Bridge comes UP (bridge_up=1): immediately switches back to mode=2 EXPORT,
	// bumping pair_gen 6->7 and config_gen 7->8 and restoring 127.0.0.1:19711.
	writeBridgeStatus(t, filepath.Join(pairDir, "bridge.status"), 1, pairID, 5, leaseExp, nowUnix+5, 12345)
	updated, gen, err = ReconcileUTCConf(opts, state)
	if err != nil {
		t.Fatalf("recovery error: %v", err)
	}
	if updated != 1 || gen != 8 {
		t.Fatalf("recovery got updated=%d gen=%d, want 1 and 8", updated, gen)
	}
	gotBytes, _ = os.ReadFile(utcConf)
	wantExport := strings.Join([]string{
		"utc-v2 mynet-prod nodeHome 8283289760467957 8 92bdba3eb158a4a10f86df189a8bb38e 15903 3",
		"peer 3722810996882027 3470419108809137 7 2 1 1 1795586400 4 00000000000000000000ffff7f000001 19711 0 " + manifest,
	}, "\n") + "\n"
	if string(gotBytes) != wantExport {
		t.Fatalf("export recovery mismatch:\ngot:\n%s\nwant:\n%s", string(gotBytes), wantExport)
	}

	// User disables UTC: immediate fallback (no debounce) even when bridge_up=1
	disabled := false
	opts.UserEnabled = &disabled
	updated, gen, err = ReconcileUTCConf(opts, state)
	if err != nil {
		t.Fatalf("user disable error: %v", err)
	}
	if updated != 1 || gen != 9 {
		t.Fatalf("user disable got updated=%d gen=%d, want 1 and 9", updated, gen)
	}
	gotBytes, _ = os.ReadFile(utcConf)
	wantDisabled := strings.Join([]string{
		"utc-v2 mynet-prod nodeHome 8283289760467957 9 92bdba3eb158a4a10f86df189a8bb38e 15903 3",
		"peer 3722810996882027 3470419108809137 8 0 1 1 0 0 00000000000000000000000000000000 0 0 " + manifest,
	}, "\n") + "\n"
	if string(gotBytes) != wantDisabled {
		t.Fatalf("user disable mismatch:\ngot:\n%s\nwant:\n%s", string(gotBytes), wantDisabled)
	}
}

func TestReconcileUTCConfStartsDirectAndActivatesFromUTCDConf(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	utcConf := filepath.Join(root, "utc.conf")
	utcdConf := filepath.Join(root, "utcd.conf")

	const pairID uint64 = 3470419108809137
	const nowUnix uint64 = 1795500000
	const leaseExp uint64 = 1795586400
	manifest := strings.Repeat("a", 64)

	// v3 utcd.conf without explicit pair_id (resolved via trust file / single peer)
	utcdBody := strings.Join([]string{
		"config_version=3",
		"state_dir=" + stateDir,
		"peer.n178.transport_id=3722810996882027",
		"peer.n178.udp_bind=127.0.0.1:19711",
	}, "\n") + "\n"
	if err := os.WriteFile(utcdConf, []byte(utcdBody), 0o600); err != nil {
		t.Fatal(err)
	}

	// GNB starts in mode=0 DIRECT UDP (never cached an export endpoint before)
	initial := strings.Join([]string{
		"utc-v2 mynet-prod nodeMac 3764021915150630 1 27f37d2a17b4ec9489e32e1ade1d4a39 43498 3",
		"peer 3722810996882027 3470419108809137 1 0 1 1 0 0 00000000000000000000000000000000 0 0 " + manifest,
	}, "\n") + "\n"
	if err := os.WriteFile(utcConf, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	pairDir := filepath.Join(stateDir, "pairs", "3470419108809137-a")
	writeLeaseJSON(t, filepath.Join(pairDir, "lease-a-to-b.json"), pairID, 6, leaseExp, manifest)
	writeLeaseJSON(t, filepath.Join(pairDir, "lease-b-to-a.json"), pairID, 6, leaseExp, manifest)
	writeBridgeStatus(t, filepath.Join(pairDir, "bridge.status"), 1, pairID, 6, leaseExp, nowUnix, 9999)

	enabled := true
	state := NewReconcileState()
	updated, gen, err := ReconcileUTCConf(ReconcileOptions{
		StateDir:       stateDir,
		UTCConfPath:    utcConf,
		UTCDConfPath:   utcdConf,
		NowUnix:        nowUnix,
		UserEnabled:    &enabled,
		ProcessAliveFn: func(pid int) bool { return pid == 9999 },
	}, state)
	if err != nil {
		t.Fatalf("activate error: %v", err)
	}
	if updated != 1 || gen != 2 {
		t.Fatalf("activate got updated=%d gen=%d, want 1 and 2", updated, gen)
	}
	gotBytes, _ := os.ReadFile(utcConf)
	want := strings.Join([]string{
		"utc-v2 mynet-prod nodeMac 3764021915150630 2 27f37d2a17b4ec9489e32e1ade1d4a39 43498 3",
		"peer 3722810996882027 3470419108809137 6 2 1 1 1795586400 4 00000000000000000000ffff7f000001 19711 0 " + manifest,
	}, "\n") + "\n"
	if string(gotBytes) != want {
		t.Fatalf("activate mismatch:\ngot:\n%s\nwant:\n%s", string(gotBytes), want)
	}
}

func TestReconcileUTCConfDeadPIDTriggersFallback(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	utcConf := filepath.Join(root, "utc.conf")

	const pairID uint64 = 3470419108809137
	const nowUnix uint64 = 1795500000
	const leaseExp uint64 = 1795586400
	manifest := strings.Repeat("2", 64)

	initial := strings.Join([]string{
		"utc-v2 mynet-prod nodeHome 8283289760467957 3 92bdba3eb158a4a10f86df189a8bb38e 15903 3",
		"peer 3722810996882027 3470419108809137 5 2 1 1 1795586400 4 00000000000000000000ffff7f000001 19711 0 " + manifest,
	}, "\n") + "\n"
	if err := os.WriteFile(utcConf, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	pairDir := filepath.Join(stateDir, "pairs", "3470419108809137-b")
	writeLeaseJSON(t, filepath.Join(pairDir, "lease-a-to-b.json"), pairID, 5, leaseExp, manifest)
	writeLeaseJSON(t, filepath.Join(pairDir, "lease-b-to-a.json"), pairID, 5, leaseExp, manifest)
	// Stale bridge_up=1 from a crashed utcd PID
	writeBridgeStatus(t, filepath.Join(pairDir, "bridge.status"), 1, pairID, 5, leaseExp, nowUnix, 77777)

	enabled := true
	state := NewReconcileState()
	opts := ReconcileOptions{
		StateDir:          stateDir,
		UTCConfPath:       utcConf,
		NowUnix:           nowUnix,
		UserEnabled:       &enabled,
		DownDebounceTicks: 1,
		ProcessAliveFn:    func(pid int) bool { return false },
	}
	updated, gen, err := ReconcileUTCConf(opts, state)
	if err != nil {
		t.Fatalf("dead pid error: %v", err)
	}
	if updated != 1 || gen != 4 {
		t.Fatalf("dead pid got updated=%d gen=%d, want 1 and 4", updated, gen)
	}
	gotBytes, _ := os.ReadFile(utcConf)
	if !strings.Contains(string(gotBytes), "peer 3722810996882027 3470419108809137 6 0 1 1 0 0 00000000000000000000000000000000 0 0 ") {
		t.Fatalf("expected fallback to mode=0 DIRECT, got:\n%s", string(gotBytes))
	}
}

// P0 regression: 3-peer node (like n178) where utcd writes peer_transport= in
// [trust] across both -a and -b sides. Verifies resolveExportEndpoints covers
// all 3 pairs and ReconcileUTCConf recovers mode 0 -> 2 without silent drop.
func TestReconcileUTCConfMultiPeerTrustResolutionAndRecovery(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	utcConf := filepath.Join(root, "utc.conf")
	utcdConf := filepath.Join(root, "utcd.conf")

	const nowUnix uint64 = 1795500000
	const leaseExp uint64 = 1795586400
	m1 := strings.Repeat("1", 64)
	m2 := strings.Repeat("2", 64)
	m3 := strings.Repeat("3", 64)

	utcdBody := strings.Join([]string{
		"config_version=3",
		"state_dir=" + stateDir,
		"peer.p1.transport_id=8283289760467957",
		"peer.p1.udp_bind=127.0.0.1:19721",
		"peer.p2.transport_id=3764021915150630",
		"peer.p2.udp_bind=127.0.0.1:19710",
		"peer.p3.transport_id=9999999999999999",
		"peer.p3.udp_bind=127.0.0.1:19720",
	}, "\n") + "\n"
	if err := os.WriteFile(utcdConf, []byte(utcdBody), 0o600); err != nil {
		t.Fatal(err)
	}

	writeTrust := func(dirName string, pairID, localT, peerT uint64) {
		dir := filepath.Join(stateDir, "pairs", dirName)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		trust := fmt.Sprintf("[trust]\nversion=1\nlocal_transport=%d\npeer_transport=%d\n[binding \"a-to-b\"]\npair_id=%d\ntarget_peer_id=%d\n",
			localT, peerT, pairID, peerT)
		if err := os.WriteFile(filepath.Join(dir, "trust"), []byte(trust), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Mix of -a and -b sides on the same multi-peer node
	writeTrust("3470419108809137-a", 3470419108809137, 3722810996882027, 8283289760467957)
	writeTrust("4470419108809138-b", 4470419108809138, 3722810996882027, 3764021915150630)
	writeTrust("5470419108809139-a", 5470419108809139, 3722810996882027, 9999999999999999)

	eps := resolveExportEndpoints(utcdConf, stateDir)
	if len(eps) != 3 {
		t.Fatalf("resolveExportEndpoints got %d entries (%v), want 3", len(eps), eps)
	}
	if eps[3470419108809137].Port != 19721 || eps[4470419108809138].Port != 19710 || eps[5470419108809139].Port != 19720 {
		t.Fatalf("unexpected resolved ports: %+v", eps)
	}

	// All 3 peers currently in mode=0 DIRECT after UTC was toggled off;
	// now pair 1 and pair 2 have bridge_up=1, pair 3 still bridge_up=0.
	initial := strings.Join([]string{
		"utc-v2 mynet-prod node178 3722810996882027 15 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 1001 3",
		"peer 3764021915150630 4470419108809138 8 0 1 1 0 0 00000000000000000000000000000000 0 0 " + m2,
		"peer 8283289760467957 3470419108809137 9 0 1 1 0 0 00000000000000000000000000000000 0 0 " + m1,
		"peer 9999999999999999 5470419108809139 13 0 1 1 0 0 00000000000000000000000000000000 0 0 " + m3,
	}, "\n") + "\n"
	if err := os.WriteFile(utcConf, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, p := range []struct {
		dir    string
		pairID uint64
		up     int
		man    string
	}{
		{"3470419108809137-a", 3470419108809137, 1, m1},
		{"4470419108809138-b", 4470419108809138, 1, m2},
		{"5470419108809139-a", 5470419108809139, 0, m3},
	} {
		dir := filepath.Join(stateDir, "pairs", p.dir)
		writeLeaseJSON(t, filepath.Join(dir, "lease-a-to-b.json"), p.pairID, 6, leaseExp, p.man)
		writeLeaseJSON(t, filepath.Join(dir, "lease-b-to-a.json"), p.pairID, 6, leaseExp, p.man)
		writeBridgeStatus(t, filepath.Join(dir, "bridge.status"), p.up, p.pairID, 6, leaseExp, nowUnix, 5555)
	}

	enabled := true
	updated, gen, err := ReconcileUTCConf(ReconcileOptions{
		StateDir:       stateDir,
		UTCConfPath:    utcConf,
		UTCDConfPath:   utcdConf,
		NowUnix:        nowUnix,
		UserEnabled:    &enabled,
		ProcessAliveFn: func(pid int) bool { return pid == 5555 },
	}, NewReconcileState())
	if err != nil {
		t.Fatalf("multi-peer reconcile error: %v", err)
	}
	if updated != 2 || gen != 16 {
		t.Fatalf("got updated=%d gen=%d, want 2 and 16", updated, gen)
	}
	got, _ := os.ReadFile(utcConf)
	body := string(got)
	if !strings.Contains(body, "peer 3764021915150630 4470419108809138 9 2 1 1 1795586400 4 00000000000000000000ffff7f000001 19710 0 "+m2) {
		t.Fatalf("pair 2 (-b side) did not recover to 19710:\n%s", body)
	}
	if !strings.Contains(body, "peer 8283289760467957 3470419108809137 10 2 1 1 1795586400 4 00000000000000000000ffff7f000001 19721 0 "+m1) {
		t.Fatalf("pair 1 (-a side) did not recover to 19721:\n%s", body)
	}
	if !strings.Contains(body, "peer 9999999999999999 5470419108809139 13 0 1 1 0 0 00000000000000000000000000000000 0 0 "+m3) {
		t.Fatalf("pair 3 (bridge_up=0) should stay mode=0:\n%s", body)
	}
}

// P1-a regression: when gnb restarts and writes a new utc.identity (new boot_id
// and pid), agent automatically rebinds the utc-v2 header, bumps config_gen and
// unlocks active EXPORT peers with a single pair_gen increment, then stays
// strictly idempotent on subsequent steady-state polls (matching prod n178/n182).
func TestReconcileUTCConfRebindsIdentityOnGNBRestart(t *testing.T) {
	t.Run("warm", func(t *testing.T) { checkBridgeRebind(t, false) })
	t.Run("bridge ready one tick later", func(t *testing.T) { checkBridgeRebind(t, true) })
}
func checkBridgeRebind(t *testing.T, cold bool) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	utcConf := filepath.Join(root, "utc.conf")
	utcIdentity := filepath.Join(root, "utc.identity")

	const nowUnix uint64 = 1795500000
	const leaseExp uint64 = 1795586400
	m1 := strings.Repeat("a", 64)
	oldBoot := "11111111111111111111111111111111"
	newBoot := "22222222222222222222222222222222"

	// Existing prod-converged state (like n182: config_gen=14, pair_gen=11, mode=2)
	initial := strings.Join([]string{
		"utc-v2 mynet-prod node182 8283289760467957 14 " + oldBoot + " 15903 3",
		"peer 3722810996882027 3470419108809137 11 2 1 1 1795586400 4 00000000000000000000ffff7f000001 19711 0 " + m1,
	}, "\n") + "\n"
	if err := os.WriteFile(utcConf, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	pairDir := filepath.Join(stateDir, "pairs", "3470419108809137-b")
	writeLeaseJSON(t, filepath.Join(pairDir, "lease-a-to-b.json"), 3470419108809137, 6, leaseExp, m1)
	writeLeaseJSON(t, filepath.Join(pairDir, "lease-b-to-a.json"), 3470419108809137, 6, leaseExp, m1)
	writeBridgeStatus(t, filepath.Join(pairDir, "bridge.status"), 1, 3470419108809137, 6, leaseExp, nowUnix, 20001)

	enabled := true
	state := NewReconcileState()

	// 1) Steady-state with matching utc.identity: strictly idempotent (no bump!)
	if err := os.WriteFile(utcIdentity, []byte("identity-v1 8283289760467957 "+oldBoot+" 15903\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := ReconcileOptions{
		StateDir:       stateDir,
		UTCConfPath:    utcConf,
		NowUnix:        nowUnix,
		UserEnabled:    &enabled,
		ProcessAliveFn: func(pid int) bool { return pid == 15903 || pid == 20001 || pid == 29999 },
	}
	updated, gen, err := ReconcileUTCConf(opts, state)
	if err != nil || updated != 0 || gen != 14 {
		t.Fatalf("steady-state must be idempotent: got updated=%d gen=%d err=%v", updated, gen, err)
	}

	// 2) gnb restarts with new boot_id & pid=29999
	if err := os.WriteFile(utcIdentity, []byte("identity-v1 8283289760467957 "+newBoot+" 29999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantGen := uint64(15)
	if cold {
		writeBridgeStatus(t, filepath.Join(pairDir, "bridge.status"), 0, 3470419108809137, 6, leaseExp, nowUnix, 20001)
		updated, gen, err = ReconcileUTCConf(opts, state)
		if err != nil || updated != 0 || gen != 15 {
			t.Fatalf("unexpected change while bridge down: %d %d %v", updated, gen, err)
		}
		writeBridgeStatus(t, filepath.Join(pairDir, "bridge.status"), 1, 3470419108809137, 6, leaseExp, nowUnix, 20001)
		wantGen++
	}
	updated, gen, err = ReconcileUTCConf(opts, state)
	if err != nil || updated != 1 || gen != wantGen {
		t.Fatalf("post-restart rebind got updated=%d gen=%d err=%v, want 1, %d, nil", updated, gen, err, wantGen)
	}
	got, _ := os.ReadFile(utcConf)
	want := strings.Join([]string{
		"utc-v2 mynet-prod node182 8283289760467957 " + fmt.Sprint(wantGen) + " " + newBoot + " 29999 3",
		"peer 3722810996882027 3470419108809137 12 2 1 1 1795586400 4 00000000000000000000ffff7f000001 19711 0 " + m1,
	}, "\n") + "\n"
	if string(got) != want {
		t.Fatalf("rebound utc.conf mismatch:\ngot:\n%s\nwant:\n%s", string(got), want)
	}

	// 3) Next poll after rebind: strictly idempotent again (pair_gen stays 12, config_gen unchanged)
	updated, gen, err = ReconcileUTCConf(opts, state)
	if err != nil || updated != 0 || gen != wantGen {
		t.Fatalf("post-rebind steady-state must be idempotent: got updated=%d gen=%d err=%v", updated, gen, err)
	}
}

// P2 regression: when utc.identity carries a non-live parent PID (e.g. daemonized
// gnb) but boot_id genuinely changed, agent must log an explicit warning AND
// still rebind + unlock rather than failing silently. Malformed identity must
// also emit an explicit warning.
func TestReconcileUTCConfDeadIdentityPIDRebindsOnBootIDChangeAndLogs(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	utcConf := filepath.Join(root, "utc.conf")
	utcIdentity := filepath.Join(root, "utc.identity")

	const nowUnix uint64 = 1795500000
	const leaseExp uint64 = 1795586400
	m1 := strings.Repeat("b", 64)
	oldBoot := "33333333333333333333333333333333"
	newBoot := "44444444444444444444444444444444"

	initial := strings.Join([]string{
		"utc-v2 mynet-prod node182 8283289760467957 17 " + oldBoot + " 4679 3",
		"peer 3722810996882027 3470419108809137 14 2 1 1 1795586400 4 00000000000000000000ffff7f000001 19711 0 " + m1,
	}, "\n") + "\n"
	if err := os.WriteFile(utcConf, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	pairDir := filepath.Join(stateDir, "pairs", "3470419108809137-b")
	writeLeaseJSON(t, filepath.Join(pairDir, "lease-a-to-b.json"), 3470419108809137, 6, leaseExp, m1)
	writeLeaseJSON(t, filepath.Join(pairDir, "lease-b-to-a.json"), 3470419108809137, 6, leaseExp, m1)
	writeBridgeStatus(t, filepath.Join(pairDir, "bridge.status"), 1, 3470419108809137, 6, leaseExp, nowUnix, 20001)

	// Dead parent PID 50001 + new boot_id
	if err := os.WriteFile(utcIdentity, []byte("identity-v1 8283289760467957 "+newBoot+" 50001\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var logs []string
	enabled := true
	opts := ReconcileOptions{
		StateDir:       stateDir,
		UTCConfPath:    utcConf,
		NowUnix:        nowUnix,
		UserEnabled:    &enabled,
		ProcessAliveFn: func(pid int) bool { return pid == 20001 }, // utcd alive, identity pid 50001 dead
		Logf:           func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) },
	}
	state := NewReconcileState()
	updated, gen, err := ReconcileUTCConf(opts, state)
	if err != nil || updated != 1 || gen != 18 {
		t.Fatalf("dead-pid boot_id change should rebind: got updated=%d gen=%d err=%v", updated, gen, err)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "WARN utc.identity pid=50001 not alive") {
		t.Fatalf("expected explicit warning log, got: %v", logs)
	}
	got, _ := os.ReadFile(utcConf)
	if !strings.Contains(string(got), "utc-v2 mynet-prod node182 8283289760467957 18 "+newBoot+" 50001 3") ||
		!strings.Contains(string(got), "peer 3722810996882027 3470419108809137 15 2 1 1") {
		t.Fatalf("expected rebound header + unlocked pair_gen=15, got:\n%s", string(got))
	}

	// Next poll with same dead PID & already-matching boot_id: idempotent (zero writes)
	updated, gen, err = ReconcileUTCConf(opts, state)
	if err != nil || updated != 0 || gen != 18 {
		t.Fatalf("post-rebind dead-pid steady-state must be idempotent: got updated=%d gen=%d err=%v", updated, gen, err)
	}

	// Malformed utc.identity: must emit explicit WARN log (never silent)
	logs = nil
	if err := os.WriteFile(utcIdentity, []byte("corrupt-identity\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err = ReconcileUTCConf(opts, state)
	if err != nil {
		t.Fatalf("malformed identity should not error reconcile: %v", err)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "WARN ignoring utc.identity") {
		t.Fatalf("expected WARN log for malformed identity, got: %v", logs)
	}
}

// Regression: newly materialized utc-v2 peer rows must (a) respect the Fail-Open
// dual gate (mode=0 DIRECT when bridge_up=0, mode=2 EXPORT when bridge_up=1)
// and (b) be sorted strictly ascending by peer_id so gnb_utc_hub_parse never
// rejects utc.conf with CONFIG_INVALID.
func TestReconcileUTCConfMaterializesSortedByPeerIDAndRespectsFailOpen(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	utcConf := filepath.Join(root, "utc.conf")
	utcdConf := filepath.Join(root, "utcd.conf")

	const localID uint64 = 3722810996882027
	const existingPeerID uint64 = 8283289760467957
	const smallerNewPeerID uint64 = 3764021915150630
	const nowUnix uint64 = 1795500000
	const leaseExp uint64 = 1795586400
	mExist := strings.Repeat("1", 64)
	mNew := strings.Repeat("2", 64)

	utcdBody := strings.Join([]string{
		"config_version=3",
		"state_dir=" + stateDir,
		fmt.Sprintf("peer.p1.transport_id=%d", existingPeerID),
		"peer.p1.udp_bind=127.0.0.1:19721",
		fmt.Sprintf("peer.p2.transport_id=%d", smallerNewPeerID),
		"peer.p2.udp_bind=127.0.0.1:19710",
	}, "\n") + "\n"
	if err := os.WriteFile(utcdConf, []byte(utcdBody), 0o600); err != nil {
		t.Fatal(err)
	}

	// utc.conf initially has only existingPeerID (8283...)
	initial := strings.Join([]string{
		fmt.Sprintf("utc-v2 mynet-prod node178 %d 10 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 1001 3", localID),
		fmt.Sprintf("peer %d 3470419108809137 5 2 1 1 %d 4 00000000000000000000ffff7f000001 19721 0 %s", existingPeerID, leaseExp, mExist),
	}, "\n") + "\n"
	if err := os.WriteFile(utcConf, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	// Existing pair is healthy (bridge_up=1)
	dir1 := filepath.Join(stateDir, "pairs", "3470419108809137-a")
	writeLeaseJSON(t, filepath.Join(dir1, "lease-a-to-b.json"), 3470419108809137, 5, leaseExp, mExist)
	writeLeaseJSON(t, filepath.Join(dir1, "lease-b-to-a.json"), 3470419108809137, 5, leaseExp, mExist)
	writeBridgeStatus(t, filepath.Join(dir1, "bridge.status"), 1, 3470419108809137, 5, leaseExp, nowUnix, 5555)

	// Newly installed pair for smallerNewPeerID (3764... < 8283...) has bridge_up=0!
	dir2 := filepath.Join(stateDir, "pairs", "9990419108809138-a")
	if err := os.MkdirAll(dir2, 0o700); err != nil {
		t.Fatal(err)
	}
	leaseNew := fmt.Sprintf(
		`{"version":1,"pair_id":9990419108809138,"pair_gen":3,"expires_at":%d,"manifest":"%s","target_peer_id":%d,"source_transport_id":"%d"}`,
		leaseExp, mNew, smallerNewPeerID, localID,
	)
	if err := os.WriteFile(filepath.Join(dir2, "lease-a-to-b.json"), []byte(leaseNew), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir2, "lease-b-to-a.json"), []byte(leaseNew), 0o600); err != nil {
		t.Fatal(err)
	}
	writeBridgeStatus(t, filepath.Join(dir2, "bridge.status"), 0, 9990419108809138, 3, leaseExp, nowUnix, 5555)

	enabled := true
	updated, gen, err := ReconcileUTCConf(ReconcileOptions{
		StateDir:       stateDir,
		UTCConfPath:    utcConf,
		UTCDConfPath:   utcdConf,
		NowUnix:        nowUnix,
		UserEnabled:    &enabled,
		ProcessAliveFn: func(pid int) bool { return pid == 5555 },
	}, NewReconcileState())
	if err != nil || updated != 1 || gen != 11 {
		t.Fatalf("materialize got updated=%d gen=%d err=%v, want 1, 11, nil", updated, gen, err)
	}

	gotBytes, _ := os.ReadFile(utcConf)
	lines := strings.Split(strings.TrimSpace(string(gotBytes)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 lines, got:\n%s", string(gotBytes))
	}
	// Line 1 MUST be smallerNewPeerID (3764...) in mode=0 DIRECT (since bridge_up=0)
	wantLine1 := fmt.Sprintf("peer %d 9990419108809138 3 0 1 1 0 0 00000000000000000000000000000000 0 0 %s", smallerNewPeerID, mNew)
	if lines[1] != wantLine1 {
		t.Fatalf("line 1 must be sorted smaller peer in mode=0 DIRECT:\ngot:  %s\nwant: %s", lines[1], wantLine1)
	}
	if !strings.HasPrefix(lines[2], fmt.Sprintf("peer %d ", existingPeerID)) {
		t.Fatalf("line 2 must be larger peer_id %d, got: %s", existingPeerID, lines[2])
	}
}

func writeLeaseJSONWithPeer(t *testing.T, path string, pairID, pairGen, expiresAt uint64, manifest string, peerID uint64) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(
		`{"version":1,"pair_id":%d,"pair_gen":%d,"expires_at":%d,"manifest":"%s","target_peer_id":%d}`,
		pairID, pairGen, expiresAt, manifest, peerID,
	)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReconcileAddsMissingLeaseProjectionRow(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	utcConf := filepath.Join(root, "utc.conf")
	utcdConf := filepath.Join(root, "utcd.conf")

	const pairID uint64 = 2705111895483964
	const peerID uint64 = 8283289760467957
	const nowUnix uint64 = 1795574000
	const leaseExp uint64 = 1795660356
	manifest := strings.Repeat("a", 64)

	utcdBody := strings.Join([]string{
		"config_version=3",
		"state_dir=" + stateDir,
		fmt.Sprintf("peer.n182.transport_id=%d", peerID),
		"peer.n182.udp_bind=127.0.0.1:19101",
	}, "\n") + "\n"
	if err := os.WriteFile(utcdConf, []byte(utcdBody), 0o600); err != nil {
		t.Fatal(err)
	}

	// The hub lease exists but gnb's projection has no row yet.
	initial := "utc-v2 mynet-prod nodeMac 3764021915150630 1 27f37d2a17b4ec9489e32e1ade1d4a39 43498 3\n"
	if err := os.WriteFile(utcConf, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	pairDir := filepath.Join(stateDir, "pairs", fmt.Sprintf("%d-a", pairID))
	writeLeaseJSONWithPeer(t, filepath.Join(pairDir, "lease-a-to-b.json"), pairID, 2, leaseExp, manifest, peerID)
	writeLeaseJSONWithPeer(t, filepath.Join(pairDir, "lease-b-to-a.json"), pairID, 2, leaseExp, manifest, peerID)

	updated, gen, err := ReconcileUTCConf(ReconcileOptions{
		StateDir:        stateDir,
		UTCConfPath:     utcConf,
		UTCDConfPath:    utcdConf,
		NowUnix:         nowUnix,
		DisableFailOpen: true,
	}, nil)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if updated != 1 || gen != 2 {
		t.Fatalf("got updated=%d gen=%d, want 1 and 2", updated, gen)
	}
	got, _ := os.ReadFile(utcConf)
	want := strings.Join([]string{
		"utc-v2 mynet-prod nodeMac 3764021915150630 2 27f37d2a17b4ec9489e32e1ade1d4a39 43498 3",
		fmt.Sprintf("peer %d %d 2 2 1 1 %d 4 00000000000000000000ffff7f000001 19101 0 %s", peerID, pairID, leaseExp, manifest),
	}, "\n") + "\n"
	if string(got) != want {
		t.Fatalf("missing-row projection mismatch:\ngot:\n%s\nwant:\n%s", string(got), want)
	}
}

func TestReconcileAddsMissingRowForBSideUsingSourcePeer(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	utcConf := filepath.Join(root, "utc.conf")
	utcdConf := filepath.Join(root, "utcd.conf")

	const pairID uint64 = 2705111895483964
	const localID uint64 = 8283289760467957
	const peerID uint64 = 3764021915150630
	const leaseExp uint64 = 1795660356
	manifest := strings.Repeat("b", 64)

	utcdBody := strings.Join([]string{
		"config_version=3",
		"state_dir=" + stateDir,
		fmt.Sprintf("peer.mac.transport_id=%d", peerID),
		"peer.mac.udp_bind=127.0.0.1:19101",
	}, "\n") + "\n"
	if err := os.WriteFile(utcdConf, []byte(utcdBody), 0o600); err != nil {
		t.Fatal(err)
	}
	initial := fmt.Sprintf("utc-v2 mynet-prod nodeHome %d 1 04e7377f29aacd2dfc3d1adee7650150 8518 3\n", localID)
	if err := os.WriteFile(utcConf, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	pairDir := filepath.Join(stateDir, "pairs", fmt.Sprintf("%d-b", pairID))
	body := fmt.Sprintf(`{"version":1,"pair_id":%d,"pair_gen":2,"expires_at":%d,"manifest":"%s","target_peer_id":%d,"source_transport_id":"%d"}`,
		pairID, leaseExp, manifest, localID, peerID)
	if err := os.MkdirAll(pairDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"lease-a-to-b.json", "lease-b-to-a.json"} {
		if err := os.WriteFile(filepath.Join(pairDir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	updated, gen, err := ReconcileUTCConf(ReconcileOptions{
		StateDir:        stateDir,
		UTCConfPath:     utcConf,
		UTCDConfPath:    utcdConf,
		NowUnix:         1795574000,
		DisableFailOpen: true,
	}, nil)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if updated != 1 || gen != 2 {
		t.Fatalf("got updated=%d gen=%d, want 1 and 2", updated, gen)
	}
	got, _ := os.ReadFile(utcConf)
	wantRow := fmt.Sprintf("peer %d %d 2 2 1 1 %d 4 00000000000000000000ffff7f000001 19101 0 %s", peerID, pairID, leaseExp, manifest)
	if !strings.Contains(string(got), wantRow) {
		t.Fatalf("B-side row missing:\n%s\nwant row: %s", string(got), wantRow)
	}
}

func TestReconcileUTCConfReplacesRevokedPairIDAndSelfHealsDuplicates(t *testing.T) {
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "utcd")
	utcdConf := filepath.Join(tmp, "utcd.conf")
	utcConf := filepath.Join(tmp, "utc.conf")

	const (
		localID  = uint64(3764021915150630)
		peerID   = uint64(3722810996882027)
		oldPair  = uint64(1656921622541363)
		newPair  = uint64(2182589903044120)
		nowUnix  = uint64(1796400000)
		newExp   = uint64(1796490000)
		manifest = "1111111111111111111111111111111111111111111111111111111111111111"
	)

	utcdBody := strings.Join([]string{
		"config_version=3",
		"state_dir=" + stateDir,
		fmt.Sprintf("peer.n178.transport_id=%d", peerID),
		"peer.n178.udp_bind=127.0.0.1:19100",
	}, "\n") + "\n"
	if err := os.WriteFile(utcdConf, []byte(utcdBody), 0o600); err != nil {
		t.Fatal(err)
	}

	// Case 1: utc.conf has old revoked pair in DIRECT mode, while utcd installed newPair with active bridge.
	initial := strings.Join([]string{
		fmt.Sprintf("utc-v2 mynet-prod nodeMac %d 10 04e7377f29aacd2dfc3d1adee7650150 4857 3", localID),
		fmt.Sprintf("peer %d %d 18 0 1 1 0 0 %s 0 0 %s", peerID, oldPair, zeroAddrHex32, manifest),
	}, "\n") + "\n"
	if err := os.WriteFile(utcConf, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	newDir := filepath.Join(stateDir, "pairs", fmt.Sprintf("%d-b", newPair))
	if err := os.MkdirAll(newDir, 0o700); err != nil {
		t.Fatal(err)
	}
	leaseBody := fmt.Sprintf(`{"version":1,"pair_id":%d,"pair_gen":6,"expires_at":%d,"manifest":"%s","target_peer_id":%d,"source_transport_id":"%d"}`,
		newPair, newExp, manifest, localID, peerID)
	for _, name := range []string{"lease-a-to-b.json", "lease-b-to-a.json"} {
		if err := os.WriteFile(filepath.Join(newDir, name), []byte(leaseBody), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bridgeBody := fmt.Sprintf("bridge_up=1\npair_id=%d\npair_gen=6\nexpires_at=%d\nupdated_at=%d\npid=12345\n", newPair, newExp, nowUnix)
	if err := os.WriteFile(filepath.Join(newDir, "bridge.status"), []byte(bridgeBody), 0o600); err != nil {
		t.Fatal(err)
	}

	enabled := true
	updated, _, err := ReconcileUTCConf(ReconcileOptions{
		StateDir:       stateDir,
		UTCConfPath:    utcConf,
		UTCDConfPath:   utcdConf,
		NowUnix:        nowUnix,
		UserEnabled:    &enabled,
		ProcessAliveFn: func(pid int) bool { return pid == 12345 },
	}, nil)
	if err != nil {
		t.Fatalf("reconcile replace: %v", err)
	}
	if updated != 1 {
		t.Fatalf("want updated=1, got %d", updated)
	}
	proj, err := readProjection(utcConf)
	if err != nil {
		t.Fatalf("readProjection after replace must be canonical (no duplicate peer): %v", err)
	}
	if len(proj.Peers) != 1 || proj.Peers[0].PeerID != peerID || proj.Peers[0].PairID != newPair || proj.Peers[0].Mode != 2 {
		t.Fatalf("unexpected projection peers after replace: %+v", proj.Peers)
	}

	// Case 2: utc.conf already corrupted with duplicate peer rows -> self-heals to active pair.
	corrupted := strings.Join([]string{
		fmt.Sprintf("utc-v2 mynet-prod nodeMac %d 20 04e7377f29aacd2dfc3d1adee7650150 4857 3", localID),
		fmt.Sprintf("peer %d %d 18 0 1 1 0 0 %s 0 0 %s", peerID, oldPair, zeroAddrHex32, manifest),
		fmt.Sprintf("peer %d %d 6 2 1 1 %d 4 00000000000000000000ffff7f000001 19100 0 %s", peerID, newPair, newExp, manifest),
	}, "\n") + "\n"
	if err := os.WriteFile(utcConf, []byte(corrupted), 0o600); err != nil {
		t.Fatal(err)
	}
	updated, _, err = ReconcileUTCConf(ReconcileOptions{
		StateDir:       stateDir,
		UTCConfPath:    utcConf,
		UTCDConfPath:   utcdConf,
		NowUnix:        nowUnix,
		UserEnabled:    &enabled,
		ProcessAliveFn: func(pid int) bool { return pid == 12345 },
	}, nil)
	if err != nil {
		t.Fatalf("reconcile self-heal: %v", err)
	}
	if updated == 0 {
		t.Fatalf("expected self-heal update > 0")
	}
	proj, err = readProjection(utcConf)
	if err != nil {
		t.Fatalf("readProjection after self-heal must succeed: %v", err)
	}
	if len(proj.Peers) != 1 || proj.Peers[0].PairID != newPair || proj.Peers[0].Mode != 2 {
		t.Fatalf("unexpected projection peers after self-heal: %+v", proj.Peers)
	}
}

func TestReconcileAllOnceBootstrapsMissingUTCConfFromStatus(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_UTC_CONF_PATH", "")
	t.Setenv("MYNET_UTC_CONFIG", "")

	stateDir := filepath.Join(home, "state", "utc", "utcd")
	utcdConf := filepath.Join(home, "conf", "utc", "utcd.conf")
	nodeDir := filepath.Join(home, "conf", "online", "3764021915150630")
	utcConf := filepath.Join(nodeDir, "utc.conf")
	utcStatus := filepath.Join(nodeDir, "utc.status")

	const (
		localID  = uint64(3764021915150630)
		peerA    = uint64(3722810996882027)
		peerB    = uint64(8283289760467957)
		pairA    = uint64(5259592974626609)
		pairB    = uint64(5717508578558907)
		bootID   = "585239d876f65776405bcad7e4007c29"
		gnbPID   = 79508
		manifest = "1111111111111111111111111111111111111111111111111111111111111111"
	)
	nowUnix := uint64(time.Now().Unix())
	leaseExp := nowUnix + 86400

	if err := os.MkdirAll(filepath.Dir(utcdConf), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(nodeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	utcdBody := strings.Join([]string{
		"config_version=3",
		"state_dir=" + stateDir,
		fmt.Sprintf("peer.p1.transport_id=%d", peerA),
		"peer.p1.udp_bind=127.0.0.1:19100",
		fmt.Sprintf("peer.p2.transport_id=%d", peerB),
		"peer.p2.udp_bind=127.0.0.1:19101",
	}, "\n") + "\n"
	if err := os.WriteFile(utcdConf, []byte(utcdBody), 0o600); err != nil {
		t.Fatal(err)
	}

	// Cold-start gnb: only utc.status (NEVER_ENABLED), no utc.conf, no utc.identity, no utc.managed.
	statusBody := fmt.Sprintf("status-v1 none none %d %s 0 %d NEVER_ENABLED %d\nmetrics 0 0 0 0\n",
		localID, bootID, nowUnix, gnbPID)
	if err := os.WriteFile(utcStatus, []byte(statusBody), 0o600); err != nil {
		t.Fatal(err)
	}

	// Pair A (-b side: target_peer_id == localID) and Pair B (-a side: source_transport_id == localID).
	writePair := func(dirName string, pairID, pairGen, src, dst uint64) {
		dir := filepath.Join(stateDir, "pairs", dirName)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		lease := fmt.Sprintf(`{"version":1,"scope":"mynet-prod","pair_id":%d,"pair_gen":%d,"expires_at":%d,"manifest":"%s","source_transport_id":"%d","target_peer_id":%d}`,
			pairID, pairGen, leaseExp, manifest, src, dst)
		for _, name := range []string{"lease-a-to-b.json", "lease-b-to-a.json"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(lease), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		writeBridgeStatus(t, filepath.Join(dir, "bridge.status"), 1, pairID, pairGen, leaseExp, nowUnix, os.Getpid())
	}
	writePair(fmt.Sprintf("%d-b", pairA), pairA, 327, peerA, localID)
	writePair(fmt.Sprintf("%d-a", pairB), pairB, 180, localID, peerB)

	state := NewReconcileState()
	ReconcileAllOnce(utcdConf, home, state, nil)

	gotBytes, err := os.ReadFile(utcConf)
	if err != nil {
		t.Fatalf("expected utc.conf to be bootstrapped, got err=%v", err)
	}
	proj, err := readProjection(utcConf)
	if err != nil {
		t.Fatalf("bootstrapped utc.conf must be canonical utc-v2: %v\n%s", err, string(gotBytes))
	}
	if proj.Scope != "mynet-prod" || proj.LocalID != localID || proj.ConfigGen != 2 || proj.BootID != bootID || proj.PID != gnbPID {
		t.Fatalf("unexpected bootstrapped header: %+v", proj)
	}
	if len(proj.Peers) != 2 {
		t.Fatalf("want 2 materialized peers, got %d (%+v)", len(proj.Peers), proj.Peers)
	}
	if proj.Peers[0].PeerID != peerA || proj.Peers[0].PairID != pairA || proj.Peers[0].Mode != 2 {
		t.Fatalf("unexpected peer 0: %+v", proj.Peers[0])
	}
	if proj.Peers[1].PeerID != peerB || proj.Peers[1].PairID != pairB || proj.Peers[1].Mode != 2 {
		t.Fatalf("unexpected peer 1: %+v", proj.Peers[1])
	}

	// Second pass must be strictly idempotent (no further config_gen bumps).
	ReconcileAllOnce(utcdConf, home, state, nil)
	gotBytes2, err := os.ReadFile(utcConf)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBytes2) != string(gotBytes) {
		t.Fatalf("second ReconcileAllOnce was not idempotent:\nfirst:\n%s\nsecond:\n%s", string(gotBytes), string(gotBytes2))
	}
}

func TestBootstrapUTCConfIfMissingGuards(t *testing.T) {
	const (
		localID  = uint64(3764021915150630)
		peerID   = uint64(3722810996882027)
		pairID   = uint64(5259592974626609)
		bootID   = "585239d876f65776405bcad7e4007c29"
		nowUnix  = uint64(1796527202)
		leaseExp = uint64(1796608253)
		manifest = "1111111111111111111111111111111111111111111111111111111111111111"
	)

	setup := func(t *testing.T) (stateDir, nodeDir, utcConf string) {
		t.Helper()
		root := t.TempDir()
		stateDir = filepath.Join(root, "state")
		nodeDir = filepath.Join(root, "node")
		utcConf = filepath.Join(nodeDir, "utc.conf")
		if err := os.MkdirAll(nodeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		statusBody := fmt.Sprintf("status-v1 none none %d %s 0 %d NEVER_ENABLED 79508\n", localID, bootID, nowUnix)
		if err := os.WriteFile(filepath.Join(nodeDir, "utc.status"), []byte(statusBody), 0o600); err != nil {
			t.Fatal(err)
		}
		pairDir := filepath.Join(stateDir, "pairs", fmt.Sprintf("%d-b", pairID))
		if err := os.MkdirAll(pairDir, 0o700); err != nil {
			t.Fatal(err)
		}
		lease := fmt.Sprintf(`{"version":1,"scope":"mynet-prod","pair_id":%d,"pair_gen":10,"expires_at":%d,"manifest":"%s","source_transport_id":"%d","target_peer_id":%d}`,
			pairID, leaseExp, manifest, peerID, localID)
		for _, name := range []string{"lease-a-to-b.json", "lease-b-to-a.json"} {
			if err := os.WriteFile(filepath.Join(pairDir, name), []byte(lease), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return stateDir, nodeDir, utcConf
	}

	enabled := true
	disabled := false

	t.Run("skips when utc.managed exists", func(t *testing.T) {
		stateDir, nodeDir, utcConf := setup(t)
		if err := os.WriteFile(filepath.Join(nodeDir, "utc.managed"), []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		ok, err := BootstrapUTCConfIfMissing(ReconcileOptions{
			StateDir:    stateDir,
			UTCConfPath: utcConf,
			NowUnix:     nowUnix,
			UserEnabled: &enabled,
		})
		if err != nil || ok {
			t.Fatalf("got ok=%v err=%v, want false nil", ok, err)
		}
		if _, err := os.Stat(utcConf); !os.IsNotExist(err) {
			t.Fatalf("utc.conf should not be created when utc.managed exists")
		}
	})

	t.Run("skips when user disabled UTC", func(t *testing.T) {
		stateDir, _, utcConf := setup(t)
		ok, err := BootstrapUTCConfIfMissing(ReconcileOptions{
			StateDir:    stateDir,
			UTCConfPath: utcConf,
			NowUnix:     nowUnix,
			UserEnabled: &disabled,
		})
		if err != nil || ok {
			t.Fatalf("got ok=%v err=%v, want false nil", ok, err)
		}
	})

	t.Run("skips when utc.status is not NEVER_ENABLED", func(t *testing.T) {
		stateDir, nodeDir, utcConf := setup(t)
		statusBody := fmt.Sprintf("status-v1 mynet-prod nodeHome %d %s 5 %d CONFIG_MISSING 79508\n", localID, bootID, nowUnix)
		if err := os.WriteFile(filepath.Join(nodeDir, "utc.status"), []byte(statusBody), 0o600); err != nil {
			t.Fatal(err)
		}
		ok, err := BootstrapUTCConfIfMissing(ReconcileOptions{
			StateDir:    stateDir,
			UTCConfPath: utcConf,
			NowUnix:     nowUnix,
			UserEnabled: &enabled,
		})
		if err != nil || ok {
			t.Fatalf("got ok=%v err=%v, want false nil", ok, err)
		}
	})

	t.Run("skips when lease is expired", func(t *testing.T) {
		stateDir, _, utcConf := setup(t)
		ok, err := BootstrapUTCConfIfMissing(ReconcileOptions{
			StateDir:    stateDir,
			UTCConfPath: utcConf,
			NowUnix:     leaseExp + 10,
			UserEnabled: &enabled,
		})
		if err != nil || ok {
			t.Fatalf("got ok=%v err=%v, want false nil", ok, err)
		}
	})
}

func TestReconcileUTCConfNoPingPongAcrossExpiredPairs(t *testing.T) {
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "utcd")
	utcdConf := filepath.Join(tmp, "utcd.conf")
	utcConf := filepath.Join(tmp, "utc.conf")

	const (
		localID  = uint64(3764021915150630)
		peerID   = uint64(8283289760467957)
		oldPair  = uint64(2705111895483964)
		newPair  = uint64(5717508578558907)
		oldExp   = uint64(1795660356)
		newExp   = uint64(1796450000)
		nowUnix  = uint64(1796600000) // both leases expired
		manifest = "1111111111111111111111111111111111111111111111111111111111111111"
	)

	utcdBody := strings.Join([]string{
		"config_version=3",
		"state_dir=" + stateDir,
		fmt.Sprintf("peer.n182.transport_id=%d", peerID),
		"peer.n182.udp_bind=127.0.0.1:19101",
	}, "\n") + "\n"
	if err := os.WriteFile(utcdConf, []byte(utcdBody), 0o600); err != nil {
		t.Fatal(err)
	}

	writePair := func(pairID, pairGen, exp uint64) {
		dir := filepath.Join(stateDir, "pairs", fmt.Sprintf("%d-a", pairID))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		body := fmt.Sprintf(`{"version":1,"pair_id":%d,"pair_gen":%d,"expires_at":%d,"manifest":"%s","source_transport_id":"%d","target_peer_id":%d}`,
			pairID, pairGen, exp, manifest, localID, peerID)
		for _, name := range []string{"lease-a-to-b.json", "lease-b-to-a.json"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	writePair(oldPair, 2, oldExp)
	writePair(newPair, 296, newExp)

	// Start with old revoked pair in mode=0 DIRECT (expires_at=0 in utc.conf).
	initial := strings.Join([]string{
		fmt.Sprintf("utc-v2 mynet-prod nodeMac %d 10 04e7377f29aacd2dfc3d1adee7650150 4857 3", localID),
		fmt.Sprintf("peer %d %d 2 0 1 1 0 0 %s 0 0 %s", peerID, oldPair, zeroAddrHex32, manifest),
	}, "\n") + "\n"
	if err := os.WriteFile(utcConf, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	enabled := true
	state := NewReconcileState()
	opts := ReconcileOptions{
		StateDir:       stateDir,
		UTCConfPath:    utcConf,
		UTCDConfPath:   utcdConf,
		NowUnix:        nowUnix,
		UserEnabled:    &enabled,
		ProcessAliveFn: func(int) bool { return false },
	}

	// Pass 1: upgrades once from oldPair -> newPair (still mode=0 because expired).
	updated, gen, err := ReconcileUTCConf(opts, state)
	if err != nil {
		t.Fatalf("pass 1 error: %v", err)
	}
	if updated != 1 || gen != 11 {
		t.Fatalf("pass 1 got updated=%d gen=%d, want 1 and 11", updated, gen)
	}
	proj, err := readProjection(utcConf)
	if err != nil || len(proj.Peers) != 1 || proj.Peers[0].PairID != newPair || proj.Peers[0].Mode != 0 {
		t.Fatalf("pass 1 unexpected projection: err=%v peers=%+v", err, proj.Peers)
	}

	// Pass 2 & 3: MUST be strictly idempotent (no ping-pong back to oldPair!).
	for pass := 2; pass <= 3; pass++ {
		updated, gen, err = ReconcileUTCConf(opts, state)
		if err != nil {
			t.Fatalf("pass %d error: %v", pass, err)
		}
		if updated != 0 || gen != 11 {
			t.Fatalf("pass %d ping-ponged: got updated=%d gen=%d, want 0 and 11", pass, updated, gen)
		}
	}
}
