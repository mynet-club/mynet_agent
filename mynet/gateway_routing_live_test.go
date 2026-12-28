//go:build linux && !android && sglab

package mynet

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestGatewayRoutingLive is invoked by the private namespace harness only.
// It tests the production nft transaction and acknowledgement with a live GNB.
func TestGatewayRoutingLive(t *testing.T) {
	dir := os.Getenv("SG_CONF_DIR")
	if dir == "" {
		t.Skip("requires isolated tests/sglab child")
	}
	self, e := os.Stat("/proc/self/ns/net")
	if e != nil {
		t.Fatal(e)
	}
	initial, e := os.Stat("/proc/1/ns/net")
	if e != nil || os.SameFile(self, initial) || os.Geteuid() != 0 || !filepath.IsAbs(dir) || filepath.Base(dir) != "1" || !strings.HasPrefix(filepath.Base(filepath.Dir(dir)), "sglive-") {
		t.Fatal("refusing non-lab network or config")
	}
	ifs, e := net.Interfaces()
	if e != nil {
		t.Fatal(e)
	}
	tun := false
	for _, iface := range ifs {
		switch iface.Name {
		case "p1561":
			tun = true
		case "lo", "p1562", "p1563":
		default:
			t.Fatalf("unexpected interface %s", iface.Name)
		}
	}
	if !tun {
		t.Fatal("lab GNB TUN missing")
	}
	f, e := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	dev, e := unix.NewIfreq("sglan0")
	if e != nil {
		t.Fatal(e)
	}
	dev.SetUint16(unix.IFF_TAP | unix.IFF_NO_PI)
	if e = unix.IoctlIfreq(int(f.Fd()), unix.TUNSETIFF, dev); e != nil {
		t.Fatal(e)
	}
	list := func() string {
		b, e := runProxyFirewall(false, []string{"nft", "list", "tables"}, "")
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	if strings.Contains(list(), "mynet_gateway") {
		t.Fatal("existing managed table")
	}
	p := GatewayRoutingPlan{
		ConfDir: dir, TunDevice: "p1561", Fwmark: 0x5300,
		Authorized: map[string]bool{"2": true, "3": true},
		DNSPins:    map[string]string{"192.0.2.21": "2", "192.0.2.22": "3"},
		Routes: []GatewayRoute{
			{LAN: "sglan0", Source: "192.0.2.11", MAC: "02:00:00:00:00:11", Scope: "all_external", Exit: "2"},
			{LAN: "sglan0", Source: "192.0.2.12", MAC: "02:00:00:00:00:12", Scope: "only_list", Exit: "3", Targets: []string{"203.0.113.0/24"}},
		},
	}
	apply := func(p GatewayRoutingPlan) string {
		t.Helper()
		if e := ApplyGatewayRouting(p); e != nil {
			t.Fatal(e)
		}
		b, e := os.ReadFile(filepath.Join(dir, "gateway.pins"))
		if e != nil {
			t.Fatal(e)
		}
		ack, e := os.ReadFile(filepath.Join(dir, "gateway.pins.ack"))
		if e != nil || len(ack) != 32 || strings.Fields(string(b))[1] != string(ack) {
			t.Fatal("driver acknowledgement mismatch", e)
		}
		return string(ack)
	}
	first := apply(p)
	if !strings.Contains(list(), "table inet mynet_gateway\n") {
		t.Fatal("nft not installed")
	}
	for i := 0; i < 2; i++ {
		if e := GatewayRoutingAddTargets("192.0.2.12", []string{"198.18.156.55"}, time.Minute); e != nil {
			t.Fatal(e)
		}
	}
	b, e := runProxyFirewall(false, []string{"nft", "list", "table", "inet", "mynet_gateway"}, "")
	if e != nil || !strings.Contains(b, "198.18.156.55") || !strings.Contains(b, "203.0.113.0/24") || !strings.Contains(b, "p1561") {
		t.Fatal("missing source set, target or guard", e)
	}
	p.Routes[0].Exit, p.Routes[1].Exit = "3", "2"
	p.Routes[1].Scope = "except_list"
	if apply(p) == first {
		t.Fatal("stale ack")
	}
	t.Log("production nft and driver acknowledged both policies, repeated TTL set update succeeded")
	apply(GatewayRoutingPlan{ConfDir: dir})
	if strings.Contains(list(), "mynet_gateway") {
		t.Fatal("nft retirement incomplete")
	}
	t.Log("driver acknowledged retirement and no managed tables remain")
}
