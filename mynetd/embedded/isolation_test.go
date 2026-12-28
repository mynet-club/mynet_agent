package embedded

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/keys"
	"github.com/mynet-club/mynet_agent/shared/creds"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

func awaitSignal(t *testing.T, signal <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for lifecycle transition")
	}
}

func TestSwitchJoinsApplyAndQuarantinesOldEvents(t *testing.T) {
	home := testHome(t, "42", "t")
	login := func(user string) error {
		return creds.SaveCredential(&creds.Credential{UserID: user, TenantID: "t", Token: "fixture"})
	}
	if err := login("a"); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("path") != bundlePath {
			http.NotFound(w, r)
			return
		}
		// Always answer for 42, including when the new node 43 asks.
		fmt.Fprint(w, `{"schema_version":2,"generation":"r1","checksum":"fixture","generated_at":"2026-01-01T00:00:00Z","driver":"gnb","node":{"id":"42"},"network":{}}`)
	}))
	defer srv.Close()
	t.Setenv("MYNET_GATEWAYS", srv.URL)
	entered, release, applied := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	var runtime Runtime
	if err := runtime.Start(Config{Apply: func() error {
		close(entered)
		<-release
		close(applied)
		return nil
	}}); err != nil {
		t.Fatal(err)
	}
	defer runtime.Stop()
	defer unblock()
	orig := runtime.active.Load()
	if orig == nil {
		t.Fatal("no active node")
	}
	frame := []byte(`{"event":"bundle_changed"}`)
	notify := func() {
		if _, err := orig.ws.HandleFrame(context.Background(), frame); err != nil {
			t.Fatal(err)
		}
	}
	notify()
	awaitSignal(t, entered)
	for i := 0; i < 100; i++ {
		notify()
	}
	if len(orig.refresh) != 1 {
		t.Fatal("push burst was not coalesced")
	}
	done := make(chan error, 1)
	go func() {
		done <- runtime.Change(func() error {
			select {
			case <-applied:
			default:
				return fmt.Errorf("account switch overtook apply")
			}
			return login("b")
		})
	}()
	awaitSignal(t, orig.ctx.Done())
	if runtime.Status().Generation != 0 {
		t.Fatal("retiring session visible")
	}
	unblock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("change did not join")
	}
	switched := runtime.Status()
	if switched.Account != "b" || switched.Node != "42" || switched.Generation <= orig.state.Generation || switched.BundleRevision != 0 {
		t.Fatal("old account state inherited")
	}
	notify()
	if len(runtime.active.Load().refresh) != 0 {
		t.Fatal("late event crossed accounts")
	}
	// Switch to another node and back under the original account.
	dir := filepath.Join(home, "conf", "online", "43")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	priv, pub, alg, err := keys.GenerateNodeKeys("gnb")
	if err != nil {
		t.Fatal(err)
	}
	if err = keys.WriteNodeKeys(dir, priv, pub, alg, "43", strings.Repeat("b", 64)); err != nil {
		t.Fatal(err)
	}
	changeNode := func(node string) error {
		m, e := domain.NewModeFile(domain.ModeOnline, domain.ActiveTarget{TenantID: "t", NodeID: node})
		if e != nil {
			return e
		}
		raw, err := domain.EncodePretty(m)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(home, "conf", "mode.json"), raw, 0600)
	}
	if err = runtime.Change(func() error { return changeNode("43") }); err != nil {
		t.Fatal(err)
	}
	if runtime.Status().Node != "43" {
		t.Fatal("node did not change")
	}
	path := filepath.Join(utils.VarDirPath(), "bundle.json")
	if err = os.WriteFile(path, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, _, _, err = runtime.Sync(ctx, true); err == nil || !strings.Contains(err.Error(), "identity mismatch") {
		t.Fatalf("wrong-node envelope: %v", err)
	}
	if b, e := os.ReadFile(path); e != nil || string(b) != "keep" {
		t.Fatal("wrong node replaced cache")
	}
	if err = runtime.Change(func() error {
		if e := login("a"); e != nil {
			return e
		}
		return changeNode("42")
	}); err != nil {
		t.Fatal(err)
	}
	if st := runtime.Status(); st.Account != "a" || st.Node != "42" || st.Generation <= switched.Generation {
		t.Fatal("ABA generation reuse")
	}
	if _, _, _, err = runtime.SyncGeneration(ctx, orig.state.Generation, false); err != ErrInactive {
		t.Fatal("old request accepted")
	}
}

func TestLateHeartbeatCannotPublishAfterStop(t *testing.T) {
	testHome(t, "42", "t")
	started := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("path") != heartbeatPath {
			http.NotFound(w, r)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		close(started)
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
		fmt.Fprint(w, `{"observed_ip":"192.0.2.7"}`)
	}))
	defer srv.Close()
	t.Setenv("MYNET_GATEWAYS", srv.URL)
	var r Runtime
	if e := r.Start(Config{Apply: func() error { return nil }}); e != nil {
		t.Fatal(e)
	}
	defer r.Stop()
	s := r.active.Load()
	if s == nil {
		t.Fatal("no heartbeat session")
	}
	r.UpdateVPN(s.state.Generation, VPNStats{Running: true})
	awaitSignal(t, started)
	r.Stop()
	if s.state.ObservedIP != "" || s.state.HeartbeatOK || s.state.LastError != "" || r.Status().Generation != 0 {
		t.Fatal("retired heartbeat published")
	}
}

func TestHeartbeatWaitsForControl(t *testing.T) {
	testHome(t, "42", "t")
	beats := make(chan struct{}, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Query().Get("path") != heartbeatPath {
			http.NotFound(w, req)
			return
		}
		beats <- struct{}{}
		fmt.Fprint(w, "{}")
	}))
	defer srv.Close()
	t.Setenv("MYNET_GATEWAYS", srv.URL)
	entered, grant, released := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var r Runtime
	err := r.Start(Config{Apply: func() error { return nil }, EnterControl: func(ctx context.Context) (func(), error) {
		close(entered)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-grant:
			return func() { close(released) }, nil
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	awaitSignal(t, entered)
	r.UpdateVPN(r.Status().Generation, VPNStats{Running: true})
	select {
	case <-beats:
		t.Fatal("sent heartbeat before acquiring control")
	case <-time.After(150 * time.Millisecond):
	}
	close(grant)
	awaitSignal(t, beats)
	gen := r.Status().Generation
	r.NetworkRebound(gen + 1)
	select {
	case <-beats:
		t.Fatal("stale generation woke heartbeat")
	case <-time.After(150 * time.Millisecond):
	}
	r.NetworkRebound(gen)
	awaitSignal(t, beats)
	r.NetworkRebound(gen)
	select {
	case <-beats:
		t.Fatal("duplicate rebind woke heartbeat")
	case <-time.After(150 * time.Millisecond):
	}
	r.Stop()
	r.NetworkRebound(gen)
	awaitSignal(t, released)
	t.Log("VPN start queued until grant, lease released after Stop")
}

func TestAndroidReboundInterruptsOldHeartbeat(t *testing.T) {
	testHome(t, "42", "t")
	active, canceled, fresh := make(chan struct{}), make(chan struct{}), make(chan struct{}, 1)
	var first sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Query().Get("path") != heartbeatPath {
			http.NotFound(w, req)
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		old := false
		first.Do(func() { old = true; close(active) })
		if old {
			select {
			case <-req.Context().Done():
				close(canceled)
			case <-time.After(6 * time.Second):
			}
			return
		}
		fmt.Fprint(w, "{}")
		select {
		case fresh <- struct{}{}:
		default:
		}
	}))
	defer srv.Close()
	t.Setenv("MYNET_GATEWAYS", srv.URL)
	var r Runtime
	if err := r.Start(Config{Platform: "android", Apply: func() error { return nil }}); err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	gen := r.Status().Generation
	r.UpdateVPN(gen, VPNStats{Running: true})
	awaitSignal(t, active)
	r.NetworkRebound(gen)
	awaitSignal(t, canceled)
	awaitSignal(t, fresh)
	if r.Status().Generation != gen {
		t.Fatal("rebound retired the control session")
	}
}
