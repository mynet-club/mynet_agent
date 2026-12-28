//go:build linux && !android

package mynet

import (
	"net/netip"
	"strings"
	"testing"
)

func TestGatewayLANObservations(t *testing.T) {
	lans := gatewayLANPrefixes{"br-lan": {netip.MustParsePrefix("192.168.1.1/24")}}
	for _, name := range []string{"lo", "wan0", "docker0", "gnb_tun", "br-48808", "veth123", "tun0", "wg0", "pppoe-wan"} {
		if gatewayLANName(name, false) {
			t.Fatal(name)
		}
	}
	for _, name := range []string{"br-lan", "ens33.10", "eno1.100", "bond0"} {
		if !gatewayLANName(name, false) {
			t.Fatalf("expected LAN interface %q to be allowed", name)
		}
	}
	lines := "192.168.1.10 dev br-lan lladdr 02:00:00:00:00:01 REACHABLE\n" +
		"192.168.1.11 dev br-lan FAILED\n" +
		"192.168.1.12 dev wan lladdr 02:00:00:00:00:02 PERMANENT\n" +
		"192.168.1.13 dev br-lan lladdr 02:00:00:00:00:03 STALE\n" +
		"192.168.1.14 dev br-lan lladdr 02:00:00:00:00:04 DELAY\n"
	if n := gatewayNeighbors(lines, lans); len(n) != 3 || n[0].IP != "192.168.1.10" || n[1].Neighbor != "STALE" || n[2].Neighbor != "DELAY" {
		t.Fatal(n)
	}
	raw := "0 02:00:00:00:00:01 192.168.1.10 client *\n50 02:00:00:00:00:02 192.168.1.11 old *\n1000 02:00:00:00:00:03 192.168.1.255 bad *\n"
	if n, e := gatewayLeases(strings.NewReader(raw), lans, 100); e != nil || len(n) != 1 || n[0].Hostname != "client" {
		t.Fatal(n, e)
	}
	lans["guest"] = lans["br-lan"]
	if n, e := gatewayLeases(strings.NewReader(raw), lans, 100); e != nil || len(n) != 0 {
		t.Fatal(n, e)
	}
}

func TestGatewayNetifdSideRouter(t *testing.T) {
	for raw, want := range map[string]string{
		`{"interface":[{"interface":"lan","up":true,"l3_device":"br-lan"},{"interface":"wan","l3_device":"eth1"}]}`: "br-lan",
		`{"interface":[{"interface":"lan","up":true,"device":"br-lan"},{"interface":"wan","l3_device":"eth1"}]}`:    "br-lan",
		`{"interface":[{"interface":"lan","up":true,"l3_device":"br-lan"},{"interface":"wan6","device":"br-lan"}]}`: "",
		`{"interface":[{"interface":"lan","up":false,"l3_device":"br-lan"}]}`:                                       "",
		`{}`: "",
	} {
		if got := gatewayNetifdLAN([]byte(raw)); got != want {
			t.Errorf("got %q want %q", got, want)
		}
	}
}

func TestGatewayUCIStaticHosts(t *testing.T) {
	lans := gatewayLANPrefixes{"br-lan": {netip.MustParsePrefix("192.168.1.1/24")}}
	uci := `
# OpenWrt /etc/config/dhcp
config dnsmasq
	option domainneeded '1'

config dhcp 'lan'
	option interface 'lan'

config host
	option name 'nas-box'
	option mac '02:00:00:00:00:10'
	option ip '192.168.1.50'

config host 'dual_nic'
	option name "workstation"
	list mac '02:00:00:00:00:11'
	list mac '02:00:00:00:00:12'
	option ip 192.168.1.51 # inline comment

config host
	option name 'space_macs'
	option mac '02:00:00:00:00:13 02:00:00:00:00:14'
	option ip '192.168.1.52'

config host
	option name 'other_subnet'
	option mac '02:00:00:00:00:15'
	option ip '10.0.0.50'
`
	obs, err := gatewayUCIStaticHosts(strings.NewReader(uci), lans)
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 5 {
		t.Fatalf("got %d obs: %+v", len(obs), obs)
	}
	if obs[0].LAN != "br-lan" || obs[0].IP != "192.168.1.50" || obs[0].MAC != "02:00:00:00:00:10" || obs[0].Hostname != "nas-box" || obs[0].LeaseUntil != 1<<63-1 {
		t.Fatalf("unexpected first host: %+v", obs[0])
	}
	if obs[1].Hostname != "workstation" || obs[2].MAC != "02:00:00:00:00:12" || obs[4].IP != "192.168.1.52" {
		t.Fatalf("unexpected multi-mac hosts: %+v", obs)
	}
	// Ambiguous overlapping subnet must drop static hosts just like dnsmasq leases.
	lans["guest"] = lans["br-lan"]
	if dup, err := gatewayUCIStaticHosts(strings.NewReader(uci), lans); err != nil || len(dup) != 0 {
		t.Fatalf("expected 0 on overlapping LANs, got %+v err=%v", dup, err)
	}
}
