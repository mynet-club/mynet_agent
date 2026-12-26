package gateway

import (
	"context"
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

// The fixture supplies the trusted backend response and WS registration.
// Both TLS relay and node policy projection use the production code.
func TestProbeHeartbeatDelivery(t *testing.T) {
	root := t.TempDir()
	t.Setenv("MYNET_HOME", root)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Node-Signature") != "fixture" {
			w.WriteHeader(403)
			return
		}
		w.Header().Set(VerifiedHeader, r.Header.Get("X-Node-Id"))
		w.Header().Set("X-MyNet-Probe-Scope", "1/7/up")
	}))
	defer backend.Close()
	s := NewServer(backend.URL, "")
	srv := httptest.NewTLSServer(s.Handler())
	defer srv.Close()
	beat := func(id string) {
		t.Helper()
		c := nodehttp.Client{ProbeDir: filepath.Join(root, id)}
		req := nodehttp.Request{Method: "POST", Node: id, Path: "/api/v1/node/heartbeat", Sign: func(string, string, string, string) string { return "fixture" }, Current: func() bool { return true }}
		status, _, _, _, err := c.Do(context.Background(), srv.Client(), []string{srv.URL + "/v1/relay"}, req, false)
		if err != nil || status != 200 {
			t.Fatal(status, err)
		}
	}
	for _, id := range []string{"2", "3"} {
		s.Registry().Register(id)
		defer s.Registry().Unregister(id)
		if err := os.Mkdir(filepath.Join(root, id), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, id, "probe.enabled"), []byte("probe-v1\n"), 0600); err != nil {
			t.Fatal(err)
		}
		beat(id)
	}
	output := filepath.Join(root, "index.policy")
	update := func(want bool) {
		t.Helper()
		now := time.Now()
		if err := s.publishProbe([]Grant{{Tenant: 1, Network: 7, A: 2, B: 3, Until: now.Unix() + 60}}, output, now); err != nil {
			t.Fatal(err)
		}
		beat("2")
		beat("3")
		for _, path := range []string{output, filepath.Join(root, "2", "probe.policy"), filepath.Join(root, "3", "probe.policy")} {
			data, err := os.ReadFile(path)
			if err != nil || strings.Contains(string(data), "\n2 3\n") != want {
				t.Fatal(path, err, string(data))
			}
		}
	}
	update(true)
	s.Registry().Unregister("3")
	update(false)
	s.Registry().Register("3")
	beat("3")
	update(true)
	// Linux only, explicitly selected by the isolated native fixture.
	if fixture := os.Getenv("MYNET_TEST_PROBE_LINUX"); fixture != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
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
		for {
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
				return
			case <-ticker.C:
				update(true)
			}
		}
	}
}
