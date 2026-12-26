package nodehttp

import (
	"context"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/gateway"
	"github.com/mynet-club/mynet_agent/gateway/probecoord"
)

func TestProbeRelayAndPair(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-MyNet-Probe-Scope", "2/3/up")
		if r.Header.Get("X-Test") == "verified" {
			w.Header().Set(gateway.VerifiedHeader, "42")
		}
	}))
	defer backend.Close()
	s := gateway.NewServer(backend.URL, "")
	s.SampleUDP = true
	s.Registry().RegisterCtx("42", nil)
	k := probecoord.Key{Tenant: 2, Network: 3, Node: 42}
	beat := func(tag string) string {
		r := httptest.NewRequest("POST", "/v1/relay?path=/api/v1/node/heartbeat", nil)
		r.Header.Set("X-Test", tag)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != 200 || w.Header().Get("X-MyNet-Probe-Scope") != "" {
			t.Fatal(w.Code)
		}
		return w.Header().Get("X-MyNet-Probe-Pair")
	}
	if beat("") != "" {
		t.Fatal("unverified sample")
	}
	ids, err := hex.DecodeString(beat("verified"))
	if err != nil || len(ids) != 24 || !s.ProbeOnline(k, time.Now()) {
		t.Fatal("verified beat")
	}
	for _, other := range []probecoord.Key{{Tenant: 1, Network: 3, Node: 42}, {Tenant: 2, Network: 4, Node: 42}} {
		if s.ProbeOnline(other, time.Now()) {
			t.Fatal("scope leak")
		}
	}
	if s.ProbeOnline(k, time.Now().Add(probecoord.TTL)) {
		t.Fatal("stale")
	}
	var ports [2]int
	ip := net.IPv4(127, 0, 0, 1)
	for i := range ports {
		c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		ports[i] = c.LocalAddr().(*net.UDPAddr).Port
		go s.Probes.Serve(c, i)
	}
	sendPair(ip, ids, ports)
	end := time.Now().Add(time.Second)
	for {
		state, _ := s.Probes.Lookup(k, time.Now())
		if !state.Sampled.IsZero() {
			if state.Samples[0] != state.Samples[1] {
				t.Fatal("socket changed")
			}
			break
		}
		if time.Now().After(end) {
			t.Fatal("no UDP pair")
		}
		time.Sleep(time.Millisecond)
	}
	s.Probes.Beat(k, false, true, time.Now())
	if s.ProbeOnline(k, time.Now()) {
		t.Fatal("down")
	}
}

func TestProbeSeparateTLSHost(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(gateway.VerifiedHeader, "42")
		w.Header().Set("X-MyNet-Probe-Scope", "2/3/up")
	}))
	defer backend.Close()
	s := gateway.NewServer(backend.URL, "")
	s.AutoProbe = true
	s.SampleUDP = true
	s.RequireProbeNAT(true)
	s.ProbeHost = "probe-dsplat.mynet.club"
	server := httptest.NewTLSServer(s.Handler())
	defer server.Close()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "probe.enabled"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	c := Client{ProbeDir: dir}
	resolved := make(chan string, 1)
	c.probe.lookupIP = func(_ context.Context, family, host string) ([]netip.Addr, error) {
		resolved <- family + "/" + host
		return []netip.Addr{netip.MustParseAddr("10.1.2.3"), netip.MustParseAddr("8.8.8.8")}, nil
	}
	r := Request{Method: "POST", Path: "/api/v1/node/heartbeat", Node: "42", Body: []byte("{}"), SignedBody: []byte("{}"), Current: func() bool { return true }, Sign: func(_, _, _, _ string) string { return "test" }}
	code, _, _, _, err := c.Do(context.Background(), server.Client(), []string{server.URL + "/v1/relay"}, r, false)
	if err != nil || code != 200 {
		t.Fatal(code, err)
	}
	select {
	case host := <-resolved:
		if host != "ip4/probe-dsplat.mynet.club" {
			t.Fatal(host)
		}
	case <-time.After(time.Second):
		t.Fatal("missing native observation")
	}
	for end := time.Now().Add(time.Second); time.Now().Before(end); {
		b, e := os.ReadFile(filepath.Join(dir, "probe.need.udp"))
		if e == nil {
			fields := strings.Fields(string(b))
			if len(fields) != 3 || fields[1] != "134744072" || len(fields[2]) != 48 {
				t.Fatal("incorrect GNB observation handoff")
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("no observation handoff")
}
