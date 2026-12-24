package embedded

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/keys"
	"github.com/mynet-club/mynet_agent/shared/creds"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// Exercise the real HTTP reader and cache on a device, using only loopback and
// a temporary Agent home. The old response is valid even for the new account
// in the same-node case, so node validation alone cannot make this pass.
func TestRetireDuringDownload(t *testing.T) {
	for _, action := range []string{"account", "node", "stop", "reclaim", "aba"} {
		t.Run(action, func(t *testing.T) {
			home := testHome(t, "42", "t")
			login := func(user string) error {
				return creds.SaveCredential(&creds.Credential{UserID: user, TenantID: "t", Token: "fixture"})
			}
			if e := login("a"); e != nil {
				t.Fatal(e)
			}
			node, user := "42", "a"
			if action == "account" {
				user = "b"
			}
			if action == "node" {
				node = "43"
				dir := filepath.Join(home, "conf", "online", node)
				if e := os.MkdirAll(dir, 0700); e != nil {
					t.Fatal(e)
				}
				priv, pub, alg, e := keys.GenerateNodeKeys("gnb")
				if e != nil {
					t.Fatal(e)
				}
				if e = keys.WriteNodeKeys(dir, priv, pub, alg, node, strings.Repeat("b", 64)); e != nil {
					t.Fatal(e)
				}
			}
			envelope := func(n, rev string) []byte {
				return []byte(fmt.Sprintf(`{"schema_version":2,"generation":"%s","checksum":"fixture","generated_at":"2026-01-01T00:00:00Z","driver":"gnb","node":{"id":"%s"},"network":{}}`, rev, n))
			}
			partial, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var once sync.Once
			resume := func() { once.Do(func() { close(release) }) }
			var requests, applies atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("path") != bundlePath {
					http.NotFound(w, r)
					return
				}
				i := requests.Add(1)
				id := r.Header.Get("X-Node-Id")
				if i != 2 {
					w.Write(envelope(id, fmt.Sprint(i)))
					return
				}
				defer close(done)
				b := envelope(id, "late")
				w.Header().Set("Content-Length", fmt.Sprint(len(b)))
				if _, e := w.Write(b[:32]); e != nil {
					t.Error(e)
					return
				}
				w.(http.Flusher).Flush()
				close(partial)
				<-release
				w.Write(b[32:])
			}))
			defer srv.Close()
			defer resume()
			t.Setenv("MYNET_GATEWAYS", srv.URL)
			path := filepath.Join(utils.VarDirPath(), "bundle.json")
			var r Runtime
			cfg := Config{Apply: func() error { applies.Add(1); return nil }}
			epoch := filepath.Join(home, "var", "identity.epoch")
			shared := action == "aba" || action == "reclaim"
			if shared {
				cfg.Shared = func() (SharedState, error) { v, e := ReadEpoch(epoch); return SharedState{Epoch: v, Passive: true}, e }
			}
			if e := r.Start(cfg); e != nil {
				t.Fatal(e)
			}
			defer r.Stop()
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			download := func(id, rev string) {
				t.Helper()
				got, _, updated, e := r.Sync(ctx, true)
				if e != nil || !updated || got != id || r.Status().BundleRevision != 1 {
					t.Fatalf("download node=%s updated=%v err=%v", got, updated, e)
				}
				b, e := os.ReadFile(path)
				if e != nil || !bytes.Equal(b, envelope(id, rev)) {
					t.Fatal("cache mismatch", e)
				}
				t.Logf("account=%s node=%s gen=%d revision=%s cache=%x", r.Status().Account, id, r.Status().Generation, rev, sha256.Sum256(b))
			}
			download("42", "1")
			before, e := os.Stat(path)
			if e != nil {
				t.Fatal(e)
			}
			old := r.Status().Generation
			result := make(chan error, 1)
			go func() { _, _, _, e := r.SyncGeneration(ctx, old, true); result <- e }()
			awaitSignal(t, partial)
			if action == "stop" {
				r.Stop()
				if r.Status().Generation != 0 {
					t.Fatal("still active")
				}
			} else if shared {
				if action == "aba" {
					if e := ChangeEpoch(epoch, func() error { return login("b") }); e != nil {
						t.Fatal(e)
					}
				}
				if e := ChangeEpoch(epoch, func() error { return login("a") }); e != nil {
					t.Fatal(e)
				}
				resume()
			} else if e := r.Change(func() error {
				if action == "account" {
					return login(user)
				}
				m, e := domain.NewModeFile(domain.ModeOnline, domain.ActiveTarget{TenantID: "t", NodeID: node})
				if e != nil {
					return e
				}
				b, e := domain.EncodePretty(m)
				if e != nil {
					return e
				}
				return os.WriteFile(filepath.Join(home, "conf", "mode.json"), b, 0600)
			}); e != nil {
				t.Fatal(e)
			}
			select {
			case e := <-result:
				if e == nil {
					t.Fatal("late success")
				}
			case <-ctx.Done():
				t.Fatal("sync did not drain")
			}
			resume()
			awaitSignal(t, done)
			if _, _, _, e := r.SyncGeneration(ctx, old, true); e != ErrInactive {
				t.Fatal("accepted old generation", e)
			}
			after, e := os.Stat(path)
			b, readErr := os.ReadFile(path)
			if e != nil || readErr != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) || !bytes.Equal(b, envelope("42", "1")) || applies.Load() != 1 || requests.Load() != 2 {
				t.Fatal("late download changed cache or applied")
			}
			t.Logf("partial=32 barrier=%s gen=%d late response released, same file/mtime/content, apply=%d", action, r.Status().Generation, applies.Load())
			if action == "stop" {
				if e := r.Start(cfg); e != nil {
					t.Fatal(e)
				}
			}
			if shared {
				r.life.Lock()
				r.reconcile()
				r.life.Unlock()
			}
			st := r.Status()
			if st.Account != user || st.Node != node || st.Generation <= old || st.BundleRevision != 0 {
				t.Fatal("new scope inherited state")
			}
			download(node, "3")
			if applies.Load() != 2 || requests.Load() != 3 {
				t.Fatal("unexpected work")
			}
		})
	}
}
