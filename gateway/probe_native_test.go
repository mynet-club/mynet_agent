package gateway

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/gateway/probecoord"
	"github.com/mynet-club/mynet_agent/mynetd/nodehttp"
)

func TestNativeObservation(t *testing.T) {
	if os.Getenv("MYNET_NATIVE_OBSERVE") == "" {
		t.Skip("isolated Linux fixture")
	}
	for _, mode := range []string{"allow", "silent", "deny", "fixed"} {
		t.Run(mode, func(t *testing.T) {
			ip := "127.0.0.1"
			if mode == "fixed" {
				ip = os.Getenv("MYNET_FIXTURE_IP")
				if ip == "" {
					t.Skip("needs isolated non-loopback IP")
				}
			} else {
				t.Setenv("MYNET_FIXTURE_IP", "")
			}
			root := t.TempDir()
			args := []string{"probe_observe.py", root}
			if mode == "deny" {
				args = append(args, "/w/deny.so")
			}
			cmd := exec.Command("python3", args...)
			cmd.Stderr = os.Stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { os.WriteFile(filepath.Join(root, "stop"), nil, 0600); cmd.Wait() }()
			reports := make(chan string, 8)
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var v struct{ Probe struct{ NAT string } }
				json.NewDecoder(r.Body).Decode(&v)
				reports <- v.Probe.NAT
				w.Header().Set(VerifiedHeader, "2")
				w.Header().Set("X-MyNet-Probe-Scope", "1/7/up")
			}))
			defer backend.Close()
			s := NewServer(backend.URL, "")
			s.AutoProbe = true
			s.SampleUDP = true
			s.RequireProbeNAT(true)
			srv := httptest.NewUnstartedServer(s.Handler())
			if mode == "fixed" {
				srv.Listener.Close()
				listener, e := net.Listen("tcp4", ip+":0")
				if e != nil {
					t.Fatal(e)
				}
				srv.Listener = listener
			}
			srv.StartTLS()
			if mode == "fixed" {
				srv.Client().Transport.(*http.Transport).TLSClientConfig.ServerName = "127.0.0.1"
			}
			defer srv.Close()
			for i := 0; i < 2; i++ {
				c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip), Port: 9101 + i})
				if e != nil {
					t.Fatal(e)
				}
				defer c.Close()
				if mode != "silent" {
					go s.Probes.Serve(c, i)
				}
			}
			dir := filepath.Join(root, "2")
			client := nodehttp.Client{ProbeDir: dir}
			beat := func() string {
				req := nodehttp.Request{Node: "2", Method: "POST", Path: "/api/v1/node/heartbeat", Body: []byte("{}"), SignedBody: []byte("{}"), Current: func() bool { return true }, Sign: func(_, _, _, _ string) string { return "fixture" }}
				code, _, _, _, err := client.Do(context.Background(), srv.Client(), []string{srv.URL + "/v1/relay"}, req, false)
				if err != nil || code != 200 {
					t.Fatal(code, err)
				}
				return <-reports
			}
			time.Sleep(2 * time.Second)
			beat()
			time.Sleep(3 * time.Second)
			state, _ := s.Probes.Lookup(probecoord.Key{Tenant: 1, Network: 7, Node: 2}, time.Now())
			if (mode == "allow" || mode == "fixed") && (state.Samples[0].Port() != 32002 || state.Samples[1] != state.Samples[0]) {
				t.Fatal(state.Samples)
			}
			if mode != "allow" && mode != "fixed" && state.Samples[0].IsValid() {
				t.Fatal("unexpected observation")
			}
			if mode == "fixed" {
				time.Sleep(27 * time.Second)
				beat()
				deadline := time.Now().Add(40 * time.Second)
				for time.Now().Before(deadline) {
					data, _ := os.ReadFile(filepath.Join(dir, "probe.need"))
					if strings.Contains(string(data), "@single,") {
						break
					}
					time.Sleep(time.Second)
				}
				if got := beat(); got != "CONE" {
					data, _ := os.ReadFile(filepath.Join(dir, "probe.need"))
					t.Fatalf("classification %s evidence %q", got, data)
				}
				return
			}
			got := beat()
			if (mode == "deny" && got != "UDP_BLOCKED") || (mode != "deny" && got != "") {
				data, _ := os.ReadFile(filepath.Join(dir, "probe.need"))
				t.Fatalf("nat %s need %q", got, data)
			}
		})
	}
}
