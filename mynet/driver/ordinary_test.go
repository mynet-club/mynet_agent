package driver

import (
	"github.com/mynet-club/mynet_agent/shared/domain"
	"os"
	"path/filepath"
	"testing"
)

func ordinaryFixture() *domain.GnbIntent {
	g := realIntent()
	g.Identity.NodeID = "1"
	g.Nodes = []domain.GnbNode{
		{NodeID: "1", TunAddress: "10.0.0.1/32"},
		{NodeID: "2", TunAddress: "10.0.0.2/32"},
		{NodeID: "3", TunAddress: "10.0.0.3/32"},
	}
	g.Routes = nil
	g.Discovery = &domain.GnbDiscovery{
		StaticNodes: []domain.GnbEndpointHint{{NodeID: "9", Endpoint: "198.51.100.9:9016", Role: "i"}},
		Ordinary:    &domain.OrdinaryDiscovery{Servers: []string{"198.51.100.8:9016"}, Peers: []string{"3", "2"}},
	}
	return g
}

func TestOrdinaryDiscoveryPartition(t *testing.T) {
	g := ordinaryFixture()
	got, err := renderOrdinary(g)
	if err != nil || got != "index 198.51.100.8 9016\npeer 2\npeer 3\n" {
		t.Fatalf("render %q: %v", got, err)
	}
	g.Discovery.Ordinary.Peers = []string{"3"}
	got, err = renderOrdinary(g)
	if err != nil || got != "index 198.51.100.8 9016\npeer 3\n" {
		t.Fatalf("revocation %q: %v", got, err)
	}
	g.Discovery.Ordinary.Peers = nil
	if got, err = renderOrdinary(g); err != nil || got != "" {
		t.Fatalf("empty %q: %v", got, err)
	}
}

func TestOrdinaryDiscoveryRejectsUnsafeInputs(t *testing.T) {
	cases := map[string]func(*domain.GnbIntent){
		"duplicate":     func(g *domain.GnbIntent) { g.Discovery.Ordinary.Peers = []string{"2", "2"} },
		"self":          func(g *domain.GnbIntent) { g.Discovery.Ordinary.Peers = []string{"1"} },
		"index":         func(g *domain.GnbIntent) { g.Discovery.Ordinary.Peers = []string{"9"} },
		"unsafe mode":   func(g *domain.GnbIntent) { g.Options.SafeIndex = false },
		"mixed indexes": func(g *domain.GnbIntent) { g.Discovery.IndexServers = []string{"198.51.100.7:9016"} },
		"same endpoint": func(g *domain.GnbIntent) { g.Discovery.Ordinary.Servers = []string{"198.51.100.9:9016"} },
		"duplicate endpoint": func(g *domain.GnbIntent) {
			g.Discovery.Ordinary.Servers = []string{"198.51.100.8:9016", "198.51.100.8:9016"}
		},
		"missing signed index": func(g *domain.GnbIntent) { g.Discovery.StaticNodes = nil },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			g := ordinaryFixture()
			change(g)
			if got, err := renderOrdinary(g); err == nil {
				t.Fatalf("accepted %q", got)
			}
		})
	}
}

func TestOrdinaryDiscoveryUnaddressedPeer(t *testing.T) {
	g := ordinaryFixture()
	g.Discovery.Ordinary.Peers = []string{"4"}
	if got, err := renderOrdinary(g); err != nil || got != "" {
		t.Fatalf("unaddressed peer %q: %v", got, err)
	}
}

func TestOrdinaryWriteIntentRevokesFile(t *testing.T) {
	d := NewGNBDriver(1)
	d.ConfDir = t.TempDir()
	g := ordinaryFixture()
	if err := d.WriteIntent(g); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(d.ConfDir, "ordinary.conf")
	if b, err := os.ReadFile(path); err != nil || string(b) != "index 198.51.100.8 9016\npeer 2\npeer 3\n" {
		t.Fatalf("file %q: %v", b, err)
	}
	g.Discovery.Ordinary.Peers = nil
	if err := d.WriteIntent(g); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("revoked file remains: %v", err)
	}
	g.Discovery.Ordinary = &domain.OrdinaryDiscovery{Servers: []string{"198.51.100.8:9016"}, Peers: []string{"2"}}
	if err := d.WriteIntent(g); err != nil {
		t.Fatal(err)
	}
	g.Discovery.Ordinary = nil
	g.Options.SafeIndex = false
	if err := d.WriteIntent(g); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("ordinary mode retained file: %v", err)
	}
}

func TestSharedIndexRequiresExplicitOptIn(t *testing.T) {
	g := ordinaryFixture()
	d := g.Discovery.Ordinary
	d.Servers = []string{g.Discovery.StaticNodes[0].Endpoint}
	if _, err := renderOrdinary(g); err == nil {
		t.Fatal("implicit shared endpoint")
	}
	d.SharedEndpoint = true
	if got, err := renderOrdinary(g); err != nil || got != "index 198.51.100.9 9016\npeer 2\npeer 3\n" {
		t.Fatalf("shared endpoint: %q %v", got, err)
	}
	d.Servers = append(d.Servers, d.Servers[0])
	if _, err := renderOrdinary(g); err == nil {
		t.Fatal("duplicate shared endpoint")
	}
}
