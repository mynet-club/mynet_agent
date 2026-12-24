package embedded

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/keys"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

func TestEmbeddedRebuildsSessionOnSameNodeKeyRotationAnd401(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("..", "..", "testdata", "bundle-envelope-v2", "gnb-minimal.json"))
	if err != nil {
		t.Fatalf("fixture unavailable: %v", err)
	}
	var mode atomic.Value
	mode.Store("reject")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("path") != bundlePath {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if mode.Load().(string) == "reject" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error_code":"INVALID_SIGNATURE"}`))
			return
		}
		_, _ = w.Write(fixture)
	}))
	defer server.Close()

	testHome(t, "1001", "tenant-rotate")
	t.Setenv("MYNET_GATEWAYS", server.URL)

	r := &Runtime{}
	if err := r.Start(Config{Apply: func() error { return nil }}); err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	firstGen := r.Status().Generation
	if firstGen == 0 {
		t.Fatal("initial session not active")
	}

	// Rotate disk keys for the SAME node without touching mode.json.
	nodeDir, err := utils.NodeRuntimePath(utils.NodeFormOnline, "1001")
	if err != nil {
		t.Fatal(err)
	}
	priv2, pub2, algo2, err := keys.GenerateNodeKeys("gnb")
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.WriteNodeKeys(nodeDir, priv2, pub2, algo2, "1001", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"); err != nil {
		t.Fatal(err)
	}

	// Trigger two consecutive non-clock 401s on the old session.
	ctx := context.Background()
	_, _, _, _ = r.SyncGeneration(ctx, firstGen, true)
	_, _, _, _ = r.SyncGeneration(ctx, firstGen, true)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if st := r.Status(); st.Generation > firstGen {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	secondGen := r.Status().Generation
	if secondGen <= firstGen {
		t.Fatalf("expected session rebuild after same-node key rotation + 401s, gen stayed %d", secondGen)
	}

	// Old generation must be rejected; new generation succeeds with the rotated key.
	if _, _, _, err := r.SyncGeneration(ctx, firstGen, true); err != ErrInactive {
		t.Fatalf("stale generation must fail with ErrInactive, got %v", err)
	}
	mode.Store("accept")
	if _, _, updated, err := r.SyncGeneration(ctx, secondGen, true); err != nil || !updated {
		t.Fatalf("new generation sync failed: updated=%v err=%v", updated, err)
	}
}
