package domain

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"testing"
	"time"
)

func gatewayPair() []GatewayBinding {
	return []GatewayBinding{
		{LAN: "office", Device: "d1", Source: netip.MustParseAddr("192.0.2.11"), DefaultExit: 103, GroupExit: 101},
		{LAN: "office", Device: "d2", Source: netip.MustParseAddr("192.0.2.12"), DefaultExit: 103, GroupExit: 101, DeviceExit: 102},
	}
}

func TestGatewayPinsPair(t *testing.T) {
	bin := os.Getenv("MYNET_SG02_TEST_BIN")
	var check func([]byte, [2]uint64)
	if bin != "" {
		check = gatewayLoopback(t)
	}
	b := gatewayPair()
	auth := map[uint64]bool{101: true, 102: true}
	var last [2]string
	for i, want := range [][2]uint64{{101, 102}, {102, 101}} {
		p, err := NewGatewayPins(uint64(i+1), b)
		if err != nil {
			t.Fatal(err)
		}
		m, err := p.DriverPins(true, auth)
		if err != nil {
			t.Fatal(err)
		}
		var args []string
		for j, d := range b {
			v, ok := p.Lookup(d.LAN, d.Source)
			if !ok || v.Exit != want[j] || m[d.Source] != v.Exit || v.View == last[j] {
				t.Fatalf("source %s pin %+v projection %v", d.Source, v, m)
			}
			last[j] = v.View
			args = append(args, strconv.FormatUint(m[d.Source], 10))
			t.Logf("revision=%d src=%s exit=%d view=%s", i+1, d.Source, v.Exit, v.View)
		}
		if last[0] == last[1] {
			t.Fatal("shared view")
		}
		if bin != "" {
			output, err := exec.Command(bin, args...).CombinedOutput()
			t.Logf("SG02 %v: %s", args, output)
			if err != nil {
				t.Fatal(err)
			}
			check(output, want)
		}
		b[0].GroupExit, b[1].GroupExit, b[1].DeviceExit = 102, 102, 101
	}
}

// GNB supplies the selected IDs. Loopback proxies replace the two remote
// nodes so the same target can independently report which relay handled it.
func gatewayLoopback(t *testing.T) func([]byte, [2]uint64) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Header.Get("X-Test-Relay"))
	}))
	t.Cleanup(target.Close)
	dst, err := url.Parse(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	relays := map[string]string{}
	for _, id := range []string{"101", "102"} {
		proxy := httputil.NewSingleHostReverseProxy(dst)
		proxy.Transport = &http.Transport{DisableKeepAlives: true}
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Header.Set("X-Test-Relay", id)
			proxy.ServeHTTP(w, r)
		}))
		t.Cleanup(s.Close)
		relays[id] = s.URL
	}
	selected := regexp.MustCompile("(?m)^SG02_SELECTED ([0-9]+) ([0-9]+)$")
	return func(output []byte, want [2]uint64) {
		match := selected.FindStringSubmatch(string(output))
		if match == nil {
			t.Fatal("missing driver decisions")
		}
		var results [2]chan string
		for i, id := range match[1:] {
			ch := make(chan string, 1)
			results[i] = ch
			go func() {
				client := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
				resp, e := client.Get(relays[id] + "/shop")
				if e != nil {
					ch <- e.Error()
					return
				}
				defer resp.Body.Close()
				body, e := io.ReadAll(resp.Body)
				if e != nil || resp.StatusCode != 200 {
					ch <- "request failed"
					return
				}
				ch <- string(body)
			}()
		}
		for i, ch := range results {
			got := <-ch
			t.Logf("device=%d target=%s/shop observed relay=%s", i+1, target.URL, got)
			if got != strconv.FormatUint(want[i], 10) {
				t.Errorf("relay %s want %d", got, want[i])
			}
		}
	}
}

func TestGatewayPinsBoundaries(t *testing.T) {
	b := gatewayPair()
	auth := map[uint64]bool{101: true, 102: true}
	p, err := NewGatewayPins(1, b)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := p.Lookup("guest", b[0].Source); ok {
		t.Fatal("cross LAN")
	}
	if _, ok := p.Lookup("office", netip.Addr{}); ok {
		t.Fatal("unknown")
	}
	if m, e := p.DriverPins(false, auth); m != nil || e != ErrPinUnsupported {
		t.Fatal("NAT", m, e)
	}
	if m, e := p.DriverPins(true, map[uint64]bool{102: true}); m != nil || e != ErrExitUnauthorized {
		t.Fatal("revoked", m, e)
	}
	b[1].Source = b[0].Source
	if m, e := NewGatewayPins(2, b); m != nil || e != ErrSourceAmbiguous {
		t.Fatal("duplicate", m, e)
	}
	b[1].LAN = "guest"
	q, e := NewGatewayPins(2, b)
	if e != nil {
		t.Fatal(e)
	}
	if m, e := q.DriverPins(true, auth); m != nil || e != ErrSourceAmbiguous {
		t.Fatal("overlap", m, e)
	}
	b = gatewayPair()
	b[1].Deny = true
	if m, e := NewGatewayPins(3, b); m != nil || e != ErrExitUnauthorized {
		t.Fatal("deny", m, e)
	}
	b[1].Deny = false
	b[1].DeviceExit, b[1].GroupExit = 0, 0
	r, e := NewGatewayPins(4, b)
	if e != nil {
		t.Fatal(e)
	}
	if v, ok := r.Lookup("office", b[1].Source); !ok || v.Exit != 103 {
		t.Fatal("default", v)
	}
	if v, _ := p.Lookup("office", b[1].Source); v.Exit != 102 {
		t.Fatal("mutated snapshot", v)
	}
}
