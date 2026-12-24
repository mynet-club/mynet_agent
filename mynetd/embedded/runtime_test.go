package embedded

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/keys"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

func testHome(t *testing.T, node, tenant string) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	t.Setenv("MYNET_DATA_HOME", filepath.Join(home, "var"))
	t.Setenv("MYNET_GATEWAYS", "http://127.0.0.1:1")
	dir, err := utils.NodeRuntimePath(utils.NodeFormOnline, node)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	priv, pub, algo, err := keys.GenerateNodeKeys("gnb")
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.WriteNodeKeys(dir, priv, pub, algo, node, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"); err != nil {
		t.Fatal(err)
	}
	mode, err := domain.NewModeFile(domain.ModeOnline, domain.ActiveTarget{TenantID: tenant, NodeID: node})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(mode)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, "conf"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "conf", "mode.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	return home
}

func TestRuntimeChangeGenerationAndStaleVPN(t *testing.T) {
	testHome(t, "node-a", "tenant-a")
	r := &Runtime{}
	if err := r.Start(Config{Apply: func() error { return nil }}); err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	first := r.Status().Generation
	if first == 0 {
		t.Fatal("runtime did not create session")
	}
	gen, err := r.ChangeGeneration(func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if gen <= first {
		t.Fatalf("generation did not advance: %d -> %d", first, gen)
	}
	before := r.Status().VPN
	r.UpdateVPN(first, VPNStats{Running: true, PeersOnline: 9})
	if got := r.Status().VPN; got != before {
		t.Fatalf("stale VPN update changed status: %+v -> %+v", before, got)
	}
	if _, _, _, err := r.SyncGeneration(context.Background(), first, false); err != ErrInactive {
		t.Fatalf("stale generation sync err=%v", err)
	}
}

func TestStopCancelsInFlightBundleFetch(t *testing.T) {
	started, released := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("path") != bundlePath {
			http.NotFound(w, r)
			return
		}
		close(started)
		select {
		case <-released:
		case <-r.Context().Done():
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()
	testHome(t, "node-b", "tenant-b")
	t.Setenv("MYNET_GATEWAYS", server.URL)
	var applies atomic.Int32
	r := &Runtime{}
	if err := r.Start(Config{Apply: func() error { applies.Add(1); return nil }}); err != nil {
		t.Fatal(err)
	}
	gen := r.Status().Generation
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { _, _, _, err := r.SyncGeneration(ctx, gen, true); result <- err }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("bundle request did not start")
	}
	r.Stop()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("sync succeeded after stop")
		}
	case <-ctx.Done():
		t.Fatal("sync did not return after stop")
	}
	close(released)
	if got := applies.Load(); got != 0 {
		t.Fatalf("Apply called %d times after cancelled fetch", got)
	}
}

func TestSyncApplyFailureRetriesAndUsesETag(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("..", "..", "testdata", "bundle-envelope-v2", "gnb-minimal.json"))
	if err != nil {
		t.Fatalf("fixture unavailable: %v", err)
	}
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("path") != bundlePath {
			http.NotFound(w, r)
			return
		}
		if requests.Add(1) == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error_code":"TIMESTAMP_SKEW","server_time":2000000000}`))
			return
		}
		ts, e := strconv.ParseInt(r.Header.Get("X-Timestamp"), 10, 64)
		if e != nil || ts < 1999999999 || ts > 2000000010 {
			t.Error("missing clock correction")
		}
		if r.Header.Get("If-None-Match") == `"rev-1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"rev-1"`)
		_, _ = w.Write(fixture)
	}))
	defer server.Close()
	testHome(t, "1001", "tenant-fixture")
	nodeDir, err := utils.NodeRuntimePath(utils.NodeFormOnline, "1001")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nodeDir, "node.conf"), []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MYNET_GATEWAYS", server.URL)
	var applies atomic.Int32
	r := &Runtime{}
	if err := r.Start(Config{Apply: func() error {
		if applies.Add(1) == 1 {
			return context.DeadlineExceeded
		}
		return nil
	}}); err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	gen := r.Status().Generation
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	_, _, updated, err := r.SyncGeneration(ctx, gen, true)
	if err == nil || !updated {
		t.Fatalf("first failed apply updated=%v err=%v", updated, err)
	}
	if got := r.State(true); got["last_error"] != context.DeadlineExceeded.Error() || got["generation"] != gen {
		t.Fatal("failed projection missing from node state")
	}
	_, _, updated, err = r.SyncGeneration(ctx, gen, false)
	if err != nil || !updated {
		t.Fatalf("retry updated=%v err=%v", updated, err)
	}
	if r.active.Load().bundleError != "" {
		t.Fatal("projection error survived successful retry")
	}
	if got := r.SyncResult(false); got["ok"] != true || got["updated"] != false || got["bundle_revision"] != int64(1) || got["node_id"] != "1001" {
		t.Fatal("incorrect 304 snapshot")
	}
	if got := requests.Load(); got != 4 {
		t.Fatalf("requests=%d want 4 (clock rejection, 200, retry 200, 304)", got)
	}
	if got := applies.Load(); got != 2 {
		t.Fatalf("Apply calls=%d want 2", got)
	}
}

func TestTasksStopCancelsJoinsAndRejectsNewWork(t *testing.T) {
	tasks := NewTasks()
	started, exited := make(chan struct{}), make(chan struct{})
	if !tasks.Go(func(ctx context.Context) { close(started); <-ctx.Done(); close(exited) }) {
		t.Fatal("Go rejected before stop")
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("task did not start")
	}
	tasks.Stop()
	select {
	case <-exited:
	default:
		t.Fatal("Stop returned before task exited")
	}
	if tasks.Go(func(context.Context) { t.Error("task ran after Stop") }) {
		t.Fatal("Go accepted after Stop")
	}
	if tasks.Do(func(context.Context) { t.Error("Do ran after Stop") }) {
		t.Fatal("Do accepted after Stop")
	}
}

func TestStopWaitsForEnteredApply(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("..", "..", "testdata", "bundle-envelope-v2", "gnb-minimal.json"))
	if err != nil {
		t.Fatalf("fixture unavailable: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("path") != bundlePath {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(fixture)
	}))
	defer server.Close()
	testHome(t, "1001", "tenant-fixture")
	t.Setenv("MYNET_GATEWAYS", server.URL)
	entered, release := make(chan struct{}), make(chan struct{})
	r := &Runtime{}
	if err := r.Start(Config{Apply: func() error { close(entered); <-release; return nil }}); err != nil {
		t.Fatal(err)
	}
	gen := r.Status().Generation
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, _, _, err := r.SyncGeneration(ctx, gen, true); done <- err }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("Apply did not start")
	}
	stopped := make(chan struct{})
	session := r.active.Load()
	go func() { r.Stop(); close(stopped) }()
	<-session.ctx.Done()
	select {
	case <-stopped:
		t.Fatal("Stop returned while Apply was in progress")
	default:
	}
	close(release)
	select {
	case <-stopped:
	case <-ctx.Done():
		t.Fatal("Stop did not join Apply")
	}
}
