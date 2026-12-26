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
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/mynetd/nodehttp"
)

func TestProbeAutoDelivery(t *testing.T)  { exerciseDelivery(t, false) }
func TestProbeReadyDelivery(t *testing.T) { exerciseDelivery(t, true) }

func exerciseDelivery(t *testing.T, pool bool) {
	root := t.TempDir()
	t.Setenv("MYNET_HOME", root)
	// Fixture verifies coverage of the demand by the signed bytes. PHP tests
	// separately verify the actual peer graph intersection.
	sign := func(body string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(body))) }
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body struct {
			Probe struct {
				NAT      string
				NATUntil int64 `json:"nat_until"`
				Epoch    string
				Ready    bool
				Need     []string
			}
		}
		if json.Unmarshal(raw, &body) != nil || body.Probe.Epoch == "" || sign(strings.Replace(string(raw), `"node_monitor":{},`, "", 1)) != r.Header.Get("X-Node-Signature") {
			w.WriteHeader(403)
			return
		}
		id := r.Header.Get("X-Node-Id")
		need := []uint64{}
		if id == "2" && len(body.Probe.Need) == 1 && body.Probe.Need[0] == "3" {
			need = append(need, 3)
		}
		report, _ := json.Marshal(map[string]any{"nat": body.Probe.NAT, "nat_until": body.Probe.NATUntil, "epoch": body.Probe.Epoch, "need": need})
		if pool {
			if !body.Probe.Ready || len(body.Probe.Need) != 0 {
				w.WriteHeader(400)
				return
			}
			report, _ = json.Marshal(map[string]any{"ready": true, "pool": []int{2, 3, 4}, "epoch": body.Probe.Epoch})
		}
		w.Header().Set(VerifiedHeader, id)
		w.Header().Set("X-MyNet-Probe-Scope", "1/7/up")
		w.Header().Set("X-MyNet-Probe-Demand", string(report))
	}))
	defer backend.Close()
	s := NewServer(backend.URL, "")
	s.AutoProbe = true
	s.RequireProbeNAT(!pool)
	srv := httptest.NewTLSServer(s.Handler())
	defer srv.Close()
	beat := func(id, peers string) {
		t.Helper()
		dir := filepath.Join(root, id)
		if err := os.WriteFile(filepath.Join(dir, "probe.need"), []byte(fmt.Sprintf("need-v1 %d @%[1]d,134744072,3000,4000,4000,4000,4000 %[2]s", time.Now().Unix(), peers)), 0600); err != nil {
			t.Fatal(err)
		}
		c := nodehttp.Client{ProbeDir: dir}
		req := nodehttp.Request{Node: id, Method: "POST", Path: "/api/v1/node/heartbeat", Body: []byte(`{"status":"up","node_monitor":{}}`), SignedBody: []byte(`{"status":"up"}`), Current: func() bool { return true }, Sign: func(_, _, _, body string) string { return sign(body) }}
		code, h, _, _, err := c.Do(context.Background(), srv.Client(), []string{srv.URL + "/v1/relay"}, req, false)
		if err != nil || code != 200 || h.Get("X-MyNet-Probe-Demand") != "" {
			t.Fatal(code, err)
		}
	}
	index := filepath.Join(root, "index.policy")
	publish := func(allowed bool) {
		t.Helper()
		if err := s.publishProbe(nil, index, time.Now()); err != nil {
			t.Fatal(err)
		}
		data, e := os.ReadFile(index)
		if e != nil || strings.Contains(string(data), "\n2 3 ") != allowed {
			t.Fatalf("unexpected policy %q %v", data, e)
		}
	}
	members := []string{"2", "3"}
	if pool {
		members = append(members, "4")
	}
	for _, id := range members {
		s.Registry().Register(id)
		defer s.Registry().Unregister(id)
		if err := os.Mkdir(filepath.Join(root, id), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, id, "probe.enabled"), []byte("probe-v1\n"), 0600); err != nil {
			t.Fatal(err)
		}
		beat(id, "")
	}
	if pool {
		publish(true)
		for _, id := range members {
			beat(id, "")
			data, err := os.ReadFile(filepath.Join(root, id, "probe.policy"))
			if err != nil || !strings.HasPrefix(string(data), "probe-v2 ") || strings.Count(string(data), "\n") != 3 {
				t.Fatalf("expected two authorized peers for %s, err=%v", id, err)
			}
		}
		return
	}
	publish(false)
	beat("2", "3")
	publish(true)
	beat("2", "3")
	beat("3", "")
	for _, id := range []string{"2", "3"} {
		b, err := os.ReadFile(filepath.Join(root, id, "probe.policy"))
		if err != nil || !strings.Contains(string(b), "\n2 3 ") {
			t.Fatal(id, err, string(b))
		}
	}
	if fixture := os.Getenv("MYNET_TEST_PROBE_AUTO"); fixture != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "python3", fixture, root)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer cmd.Process.Kill()
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		active := true
		for active {
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
				active = false
			case <-ticker.C:
				publish(true)
			}
		}
	}
	beat("2", "")
	b, err := os.ReadFile(filepath.Join(root, "2", "probe.policy"))
	if err != nil || strings.Contains(string(b), "\n2 3 ") {
		t.Fatal("retired grant returned before next tick")
	}
	publish(false)
}
