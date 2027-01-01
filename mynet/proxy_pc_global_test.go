package mynet

import (
	"context"
	"os"
	"reflect"
	"testing"
	"time"
)

func TestPCGlobalSession(t *testing.T) {
	h := newSessionHarness(t)
	now := time.Now()
	r := sessionRules("a.test")
	r.customIPs = []string{"192.168.1.2", "203.0.113.7"}
	var err error
	r.globalPrefixes, err = pcGlobalPrefixes([]string{"203.0.113.0/25", "8.8.8.8"})
	if err != nil {
		t.Fatal(err)
	}
	if err = h.s.sync(r, "utun4", now); err != nil {
		t.Fatal(err)
	}
	mustObserve(t, h, r, "a.test", now, "192.168.1.2", "203.0.113.7")
	for _, v := range []string{"10.2.3.4", "172.31.1.1", "192.168.1.2", "100.64.1.1", "127.0.0.1", "169.254.5.6", "224.0.0.1", "203.0.113.7", "8.8.8.8"} {
		if h.fib.routed(v, "utun4") {
			t.Fatal("exception", v)
		}
	}
	for _, v := range []string{"8.8.8.7", "8.8.8.9", "203.0.113.128", "172.32.0.1", "1.1.1.1"} {
		if !h.fib.routed(v, "utun4") {
			t.Fatal("missing", v)
		}
	}
	n := len(h.ops)
	if err = h.s.sync(r, "utun4", now); err != nil || n != len(h.ops) {
		t.Fatalf("refresh %v", err)
	}
	r.globalPrefixes, _ = pcGlobalPrefixes([]string{"8.8.8.7"})
	if err = h.s.sync(r, "utun4", now); err != nil || h.fib.routed("8.8.8.7", "utun4") || !h.fib.routed("8.8.8.8", "utun4") {
		t.Fatalf("roam %v", err)
	}
	if err = h.s.sync(sessionRules(), "utun4", now); err != nil || len(h.fib) != 1 {
		t.Fatal(err, h.fib)
	}
	if err = h.s.sync(r, "utun4", now); err != nil {
		t.Fatal(err)
	}
	if err = h.s.release(now); err != nil || len(h.fib) != 1 || h.fib["0.0.0.0/0"] != "en0" {
		t.Fatal(err, h.fib)
	}
}

func TestPCGlobalTransport(t *testing.T) {
	got := pcTransportIPs("wan_ipv4 1.2.3.4:9001\naddress idx=2 5.6.7.8:123 ts_sec[0]\naddress 1.2.3.4:123\nwan_ipv4 0.0.0.0:0")
	if !reflect.DeepEqual(got, []string{"1.2.3.4", "5.6.7.8"}) {
		t.Fatal(got)
	}
}

func TestPCGlobalNativeLive(t *testing.T) {
	if os.Getenv("MYNET_TEST_GNB_GLOBAL") == "" {
		t.Skip("requires running GNB with IPv4 candidates")
	}
	t.Setenv("PATH", t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := pcGNBTransportIPs(ctx)
	if err != nil || len(ips) == 0 {
		t.Fatal("native map lookup", err)
	}
	prefixes, err := pcGlobalPrefixes(ips)
	if err != nil {
		t.Fatal("route generation failed")
	}
	view := pcRouteView{}
	for _, prefix := range prefixes {
		view[prefix] = "tun"
	}
	for _, ip := range ips {
		if view.routed(ip, "tun") {
			t.Fatal("transport would enter tunnel")
		}
	}
	t.Logf("excluded %d transport IPs", len(ips))
}
