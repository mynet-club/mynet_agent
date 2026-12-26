package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/gateway/probecoord"
	"github.com/mynet-club/mynet_agent/mynetd/nodehttp"
	"github.com/mynet-club/mynet_agent/shared/probe"
)

// Only the backend authorization and WS transport are fixtures. Use real
// relay TLS, scheduling, notification queue and the production sync loop.
func TestProbeSyncWeakPath(t *testing.T) {
	root := t.TempDir()
	t.Setenv("MYNET_HOME", root)
	const beat = "/api/v1/node/heartbeat"
	sign := func(method, path, ts, body string) string {
		return fmt.Sprintf("%x", sha256.Sum256([]byte(method+path+ts+body)))
	}
	var blocked, revoked atomic.Bool
	var lost, listenerLost, heartbeatFailures atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if sign(r.Method, r.URL.Path, r.Header.Get("X-Timestamp"), string(raw)) != r.Header.Get("X-Node-Signature") {
			w.WriteHeader(403)
			return
		}
		id := r.Header.Get("X-Node-Id")
		kind := "up"
		switch r.URL.Path {
		case beat:
			if blocked.Load() {
				heartbeatFailures.Add(1)
				w.WriteHeader(504)
				return
			}
		case probe.SyncPath:
			kind = "sync"
			if (id == "2" && lost.Add(1) == 1) || (id == "3" && listenerLost.Add(1) == 1) {
				w.WriteHeader(503)
				return
			}
		default:
			w.WriteHeader(404)
			return
		}
		var body struct {
			Probe struct {
				Epoch string
				Need  []string
			}
		}
		if json.Unmarshal(raw, &body) != nil || len(body.Probe.Epoch) != 16 {
			w.WriteHeader(400)
			return
		}
		var need []int
		if !revoked.Load() && id == "2" && len(body.Probe.Need) == 1 && body.Probe.Need[0] == "3" {
			need = []int{3}
		}
		report, _ := json.Marshal(map[string]any{"epoch": body.Probe.Epoch, "need": need})
		w.Header().Set(VerifiedHeader, id)
		w.Header().Set("X-MyNet-Probe-Sync", "1")
		w.Header().Set("X-MyNet-Probe-Scope", "1/7/"+kind)
		w.Header().Set("X-MyNet-Probe-Demand", string(report))
	}))
	defer backend.Close()
	gw := NewServer(backend.URL, "")
	gw.AutoProbe = true
	srv := httptest.NewTLSServer(gw.Handler())
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	type peer struct {
		id   string
		c    *nodehttp.Client
		conn *Conn
	}
	var peers []*peer
	send := func(ctx context.Context, p *peer, path string, b []byte) error {
		req := nodehttp.Request{Node: p.id, Method: "POST", Path: path, Body: b, SignedBody: b, Sign: sign, Current: func() bool { return ctx.Err() == nil }}
		code, h, _, _, err := p.c.Do(ctx, srv.Client(), []string{srv.URL + "/v1/relay"}, req, false)
		if err != nil {
			return err
		}
		if code != 200 || h.Get("X-MyNet-Probe-Demand") != "" || h.Get("X-MyNet-Probe-Scope") != "" || h.Get("X-MyNet-Probe-Sync") != "" {
			return fmt.Errorf("HTTP %d or leaked backend state", code)
		}
		return nil
	}
	write := func(id, need string) {
		f := filepath.Join(root, id, "probe.need")
		if err := os.WriteFile(f, []byte(fmt.Sprintf("need-v1 %d %s\n", time.Now().Unix(), need)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"2", "3"} {
		dir := filepath.Join(root, id)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "probe.enabled"), []byte("probe-v1\n"), 0600); err != nil {
			t.Fatal(err)
		}
		_, conn := gw.Registry().Register(id)
		defer gw.Registry().Unregister(id)
		p := &peer{id, &nodehttp.Client{ProbeDir: dir}, conn}
		peers = append(peers, p)
		write(id, "")
		if err := send(ctx, p, beat, []byte("{}")); err != nil {
			t.Fatal(err)
		}
	}
	index := filepath.Join(root, "index.policy")
	if err := gw.publishProbe(nil, index, time.Now()); err != nil {
		t.Fatal(err)
	}
	last, _ := gw.Probes.Lookup(probecoord.Key{Tenant: 1, Network: 7, Node: 2}, time.Now())
	blocked.Store(true)
	write("2", "3")
	for _, p := range peers {
		if send(ctx, p, beat, []byte("{}")) == nil {
			t.Fatal("heartbeat unexpectedly available")
		}
	}
	if heartbeatFailures.Load() != 2 || len(gw.scheduler.Schedule(time.Now(), gw.ProbeOnline)) != 0 {
		t.Fatal("baseline unexpectedly scheduled")
	}
	t.Log("control: both heartbeats blocked, no grant")
	start := time.Now()
	for _, p := range peers {
		wg.Add(2)
		go func() {
			defer wg.Done()
			p.c.RunProbeSync(ctx, func() bool { return ctx.Err() == nil }, func(ctx context.Context, path string, b []byte) error { return send(ctx, p, path, b) })
		}()
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case raw := <-p.conn.send:
					if string(raw) != `{"event":"probe_changed"}` {
						t.Error("unexpected WS data")
						return
					}
					p.c.ProbeEvent(probe.Changed)
				}
			}
		}()
	}
	wg.Add(1)
	go func() { defer wg.Done(); gw.RunProbe(ctx, "", index) }()
	wait := func(granted bool) {
		deadline := time.Now().Add(16 * time.Second)
		for time.Now().Before(deadline) {
			ok := true
			for _, f := range []string{index, filepath.Join(root, "2/probe.policy"), filepath.Join(root, "3/probe.policy")} {
				b, err := os.ReadFile(f)
				if err != nil || len(b) == 0 || strings.Contains(string(b), "\n2 3 ") != granted {
					ok = false
					break
				}
			}
			if ok {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("grant=%t not converged, sync attempts=%d/%d", granted, lost.Load(), listenerLost.Load())
	}
	wait(true)
	if lost.Load() < 2 || listenerLost.Load() < 2 {
		t.Fatal("missing retries")
	}
	t.Logf("granted both after %s despite first pull lost on each endpoint", time.Since(start).Round(time.Millisecond))
	if fixture := os.Getenv("MYNET_TEST_PROBE_SYNC"); fixture != "" {
		fixtureCtx, stop := context.WithTimeout(ctx, 19*time.Second)
		defer stop()
		cmd := exec.CommandContext(fixtureCtx, "python3", fixture, root)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
	}
	revoked.Store(true)
	write("2", "3")
	write("3", "")
	peers[0].c.ProbeEvent(probe.Changed)
	wait(false)
	after, _ := gw.Probes.Lookup(probecoord.Key{Tenant: 1, Network: 7, Node: 2}, time.Now())
	if !last.Last.Equal(after.Last) {
		t.Fatal("sync renewed presence")
	}
	t.Log("revoked both without another heartbeat, presence lease unchanged")
}

func TestProbeSyncHintsReserveCommandQueue(t *testing.T) {
	gw := NewServer("https://example.invalid", "")
	_, c := gw.Registry().Register("2")
	gw.Registry().MarkVerified("2")
	defer gw.Registry().Unregister("2")
	k := probecoord.Key{Tenant: 1, Network: 7, Node: 2}
	next := map[probecoord.Key]probe.Policy{k: {Pairs: []probe.Pair{{A: 2, B: 3, Ticket: 5}}}}
	gw.hintProbeChanges(nil, next)
	if len(c.send) != 0 {
		t.Fatal("legacy client received hint")
	}
	c.probeHints.Store(true)
	gw.hintProbeChanges(&next, next)
	if len(c.send) != 0 {
		t.Fatal("unchanged policy generated hint")
	}
	for i := 0; i < 20; i++ {
		gw.hintProbeChanges(nil, next)
	}
	if len(c.send) != cap(c.send)/2 {
		t.Fatal("command capacity", len(c.send))
	}
}
