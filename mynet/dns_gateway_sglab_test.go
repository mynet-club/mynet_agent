//go:build linux && sglab

package mynet

import (
	"context"
	"crypto/x509"
	"fmt"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Only for the isolated tests/sglab namespace. The lab source addresses
// distinguish resolver traffic from the two clients while preserving the pin.
func TestGatewayLabService(t *testing.T) {
	if os.Getenv("SG_LAB") != "isolated" {
		t.Skip("requires private SG network")
	}
	a, b := uint64(2), uint64(3)
	if os.Getenv("SG_SWAP") == "1" {
		a, b = b, a
	}
	plan, e := domain.NewGatewayPins(1, []domain.GatewayBinding{
		{LAN: "lab", Device: "d1", Source: netip.MustParseAddr("192.0.2.11"), GroupExit: a},
		{LAN: "lab", Device: "d2", Source: netip.MustParseAddr("192.0.2.12"), GroupExit: a, DeviceExit: b},
	})
	if e != nil {
		t.Fatal(e)
	}
	m, e := plan.DriverPins(true, map[uint64]bool{2: true, 3: true})
	if e != nil {
		t.Fatal(e)
	}
	fmt.Printf("PINS 192.0.2.11=%d,192.0.2.12=%d,192.0.2.21=2,192.0.2.22=3\n", m[netip.MustParseAddr("192.0.2.11")], m[netip.MustParseAddr("192.0.2.12")])
	planDNS := SmartDNSPlan{Generation: 1, Listen: "192.0.2.1:53", ProtectedListen: "192.0.2.1:15354", Sources: map[string]SmartDNSSource{}, Trusted: []string{"https://203.0.113.55/dns-query"}, Local: []string{"192.0.2.1:5553"}}
	for ip, node := range m {
		pin, _ := plan.Lookup("lab", ip)
		planDNS.Sources[ip.String()] = SmartDNSSource{View: pin.View, Bind: fmt.Sprintf("192.0.2.%d", 19+node), Scope: "all_external", Trusted: true}
	}
	eth := os.Getenv("SG_ETH_LAB") == "1"
	if eth {
		planDNS.Listen = "0.0.0.0:15353"
		planDNS.ProtectedListen = "0.0.0.0:15354"
	}
	if e := planDNS.Validate(); e != nil {
		t.Fatal(e)
	}
	s := newSmartDNSRuntime(planDNS, nil)
	for _, n := range []int{2, 3} {
		cert, e := os.ReadFile(filepath.Join(os.Getenv("SG_ROOT"), fmt.Sprintf("ca%d.der", n)))
		if e != nil {
			t.Fatal(e)
		}
		leaf, e := x509.ParseCertificate(cert)
		if e != nil {
			t.Fatal(e)
		}
		pool := x509.NewCertPool()
		pool.AddCert(leaf)
		s.transports[fmt.Sprintf("192.0.2.%d", 19+n)].TLSClientConfig.RootCAs = pool
	}
	if eth {
		configureLabLAN(t, planDNS, m)
	}
	addr, e := net.ResolveUDPAddr("udp4", planDNS.Listen)
	if e != nil {
		t.Fatal(e)
	}
	c, e := net.ListenUDP("udp4", addr)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if eth {
		prot, e := net.ListenUDP("udp4", &net.UDPAddr{Port: 15354})
		if e != nil {
			t.Fatal(e)
		}
		defer prot.Close()
		errs := make(chan error, 2)
		go func() { errs <- s.udp(context.Background(), prot, true) }()
		go func() { errs <- s.udp(context.Background(), c, false) }()
		fmt.Println("DNS_READY")
		t.Fatal(<-errs)
	}
	fmt.Println("DNS_READY")
	t.Fatal(s.udp(context.Background(), c, false))
}

// Configure production classifier, live driver pins and the DNS NAT rules in
// the disposable gateway namespace. Independent assertions reject unmarked
// traffic and reject a public request redirected to the general listener.
func configureLabLAN(t *testing.T, dp SmartDNSPlan, pins map[netip.Addr]uint64) {
	root := os.Getenv("SG_ROOT")
	self, e := os.Stat("/proc/self/ns/net")
	if e != nil {
		t.Fatal(e)
	}
	initial, e := os.Stat("/proc/1/ns/net")
	if e != nil || os.SameFile(self, initial) || !filepath.IsAbs(root) || !strings.HasPrefix(filepath.Base(root), "sglive-") {
		t.Fatal("non-lab network or config")
	}
	ifs, e := net.Interfaces()
	if e != nil {
		t.Fatal(e)
	}
	for _, dev := range ifs {
		switch dev.Name {
		case "lo", "p1561", "sglan0", "sglan1":
		default:
			t.Fatalf("unexpected interface %s", dev.Name)
		}
	}
	p := GatewayRoutingPlan{ConfDir: filepath.Join(root, "1"), TunDevice: "p1561", Fwmark: 0x5300, Authorized: map[string]bool{"2": true, "3": true}, DNSPins: map[string]string{"192.0.2.21": "2", "192.0.2.22": "3"}}
	c := sgContext{lans: []string{"sglan0", "sglan1"}}
	for i, lan := range c.lans {
		ip := fmt.Sprintf("192.0.2.%d", 11+i)
		mac := fmt.Sprintf("02:00:00:00:00:%d", 11+i)
		p.Routes = append(p.Routes, GatewayRoute{LAN: lan, Source: ip, MAC: mac, Scope: "all_external", Exit: fmt.Sprint(pins[netip.MustParseAddr(ip)])})
		c.devices = append(c.devices, domain.GatewayDevice{LANID: lan, MAC: mac, Addresses: []string{ip}, Verified: true})
	}
	if e := ApplyGatewayRouting(p); e != nil {
		t.Fatal(e)
	}
	g := domain.GatewayIntent{Enabled: true}
	g.DNS.Mode = "auto"
	rules := c.dnsRules(g, dp) + `add table inet sg_checks
add chain inet sg_checks guard { type filter hook forward priority 1; policy accept; }
add rule inet sg_checks guard ip daddr 203.0.113.55 meta mark != 0x5300 drop
add chain inet sg_checks dns { type filter hook input priority 1; policy accept; }
add rule inet sg_checks dns ct original ip daddr 8.8.8.8 udp dport != 15354 drop
add rule inet sg_checks dns ct original ip daddr { 192.0.2.3, 192.0.2.4 } udp dport != 15353 drop
`
	if _, e := runProxyFirewall(false, []string{"nft", "-f", "-"}, rules); e != nil {
		t.Fatal(e)
	}
}
