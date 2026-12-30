package driver

import (
	"github.com/mynet-club/mynet_agent/shared/domain"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProbeLimited(t *testing.T) {
	g := &domain.GnbIntent{Identity: domain.GnbIdentity{NodeID: "1"}, Listeners: []string{"9016"}, Options: &domain.GnbOptions{}, Discovery: &domain.GnbDiscovery{StaticNodes: []domain.GnbEndpointHint{{NodeID: "2", Endpoint: "192.0.2.2:9016"}}}}
	if strings.Contains(RenderGNBNodeConf(g), "port-detect") {
		t.Fatal("default changed")
	}
	g.Options.LimitedProbe = true
	if !strings.Contains(RenderGNBNodeConf(g), "port-detect 0,9016,9016\n") || strings.Contains(RenderGNBAddressConf(g), "s|1|") {
		t.Fatal("limited without forwarder")
	}
	g.Forwarding = &domain.GnbForwarding{RelayRoutes: []domain.GnbRelayRoute{{ViaNodeID: "2"}}}
	if strings.Contains(RenderGNBAddressConf(g), "s|1|") {
		t.Fatal("missing route host")
	}
	g.Nodes = []domain.GnbNode{{NodeID: "2", TunAddress: "10.0.0.2/32"}}
	if got := RenderGNBAddressConf(g); got != "f|2|192.0.2.2|9016\ns|1|0.0.0.0|0\n" {
		t.Fatal(got)
	}
}

func TestMobileProbePolicy(t *testing.T) {
	for _, platform := range []string{"android", "ios"} {
		t.Run(platform, func(t *testing.T) {
			g := realIntent()
			g.Identity.NodeID = "1"
			g.Nodes = []domain.GnbNode{{NodeID: "2", TunAddress: "10.0.0.2/32"}}
			g.Forwarding = &domain.GnbForwarding{RelayRoutes: []domain.GnbRelayRoute{{ViaNodeID: "2"}}}
			g.Discovery = &domain.GnbDiscovery{StaticNodes: []domain.GnbEndpointHint{
				{NodeID: "2", Endpoint: "192.0.2.2:9016"},
				{NodeID: "3", Endpoint: "192.0.2.3:9016"},
				{NodeID: "1", Endpoint: "0.0.0.0:0", Role: "s"},
			}}
			for _, listener := range []string{"53120", "[::]:53120", "0.0.0.0:53120"} {
				g.Listeners = []string{listener}
				g.Options = nil
				conf := renderGNBNodeConf(g, platform)
				for _, line := range []string{"port-detect 0,53120,53120", "node-detect-worker off", "direct-forwarding on", "standard-forwarding off", "unified-forwarding off", "forward off"} {
					if !strings.Contains(conf, line+"\n") {
						t.Errorf("missing %s in %s", line, conf)
					}
				}
			}
			check := func(silent bool) {
				t.Helper()
				got := renderGNBAddressConf(g, platform)
				if strings.Contains(got, "s|1|") != silent || strings.Contains(got, "n|3|192.0.2.3|9016") == silent {
					t.Fatal(got)
				}
			}
			check(false)
			g.Options = &domain.GnbOptions{LimitedProbe: true}
			check(false)
			if !strings.Contains(renderGNBAddressConf(g, platform), "f|2|") {
				t.Fatal("missing forwarder")
			}
			g.Options.RelayOnly = true
			check(true)
			for _, ep := range []string{"0.0.0.0:9016", "192.0.2.2:0", "192.0.2.2:65536", "invalid"} {
				g.Discovery.StaticNodes[0].Endpoint = ep
				check(false)
			}
			g.Discovery.StaticNodes[0].Endpoint = "192.0.2.2:9016"
			g.Nodes = nil
			g.Routes = nil
			check(false)
		})
	}
}

func TestWriteIntentClearsStaleSilence(t *testing.T) {
	d := NewGNBDriver(2132596500330640)
	d.ConfDir = t.TempDir()
	path := filepath.Join(d.ConfDir, "address.conf")
	if err := os.WriteFile(path, []byte("s|1|0.0.0.0|0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	g := realIntent()
	g.Discovery = nil
	if err := d.WriteIntent(g); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); err != nil || len(b) != 0 {
		t.Fatalf("%q %v", b, err)
	}
}

func TestMobileRelayServiceEndpoint(t *testing.T) {
	for _, platform := range []string{"ios", "android"} {
		g := &domain.GnbIntent{
			Identity: domain.GnbIdentity{NodeID: "1"},
			Nodes:    []domain.GnbNode{{NodeID: "2", TunAddress: "10.0.0.2/32"}},
			Discovery: &domain.GnbDiscovery{ForwardNodes: []string{"2"}, StaticNodes: []domain.GnbEndpointHint{
				{NodeID: "2", Role: "n", Endpoint: "192.168.0.2:9016"},
			}},
		}
		if got := renderGNBAddressConf(g, platform); got != "n|2|192.168.0.2|9016\n" {
			t.Fatal(got)
		}
		g.Options = &domain.GnbOptions{RelayOnly: true}
		if got := renderGNBAddressConf(g, platform); got != "f|2|192.168.0.2|9016\ns|1|0.0.0.0|0\n" {
			t.Fatal(got)
		}
		g.Discovery.StaticNodes = append(g.Discovery.StaticNodes,
			domain.GnbEndpointHint{NodeID: "4", Role: "i", Endpoint: "192.0.2.4:9018"},
			domain.GnbEndpointHint{NodeID: "5", Role: "n", Endpoint: "192.0.2.5:9016"})
		if got := renderGNBAddressConf(g, platform); !strings.Contains(got, "i|4|") || strings.Contains(got, "n|5|") {
			t.Fatal(got)
		}
		g.Discovery.StaticNodes = g.Discovery.StaticNodes[:1]
		g.Discovery.ForwardNodes = []string{"3"}
		if got := renderGNBAddressConf(g, platform); got != "n|2|192.168.0.2|9016\n" {
			t.Fatal(got)
		}
	}
}

func TestMacProbeStandbyMaintainsDirect(t *testing.T) {
	g := &domain.GnbIntent{
		Identity:   domain.GnbIdentity{NodeID: "1"},
		Nodes:      []domain.GnbNode{{NodeID: "2", TunAddress: "10.0.0.2/32"}},
		Options:    &domain.GnbOptions{SafeIndex: true},
		Forwarding: &domain.GnbForwarding{Direct: true},
		Discovery: &domain.GnbDiscovery{ForwardNodes: []string{"2"}, StaticNodes: []domain.GnbEndpointHint{
			{NodeID: "2", Role: "n", Endpoint: "192.0.2.2:9016"},
			{NodeID: "3", Role: "n", Endpoint: "192.0.2.3:9016"},
		}},
	}
	normal := "n|2|192.0.2.2|9016\nn|3|192.0.2.3|9016\n"
	check := func(platform string, probe bool, want string) {
		t.Helper()
		if got := renderGNBAddresses(g, platform, probe); got != want {
			t.Fatalf("%s probe=%t: %q", platform, probe, got)
		}
	}
	check("darwin", true, "f"+normal[1:])
	check("darwin", false, normal)
	check("linux", true, normal)
	check("ios", true, normal)
	g.Options.SafeIndex = false
	check("darwin", true, normal)
	g.Options.SafeIndex = true
	g.Forwarding.RelayRoutes = []domain.GnbRelayRoute{{ViaNodeID: "3"}}
	check("darwin", true, normal)
	g.Forwarding.RelayRoutes = nil
	g.Nodes = nil
	check("darwin", true, normal)
}

func TestProbeDefaultDriverCompatibility(t *testing.T) {
	for _, tc := range []struct {
		version, features string
		want              bool
	}{
		{"1.6.0.9", "probe-v1 probe-v2", false},
		{"1.7.0-dev", "probe-v1 probe-v2", false},
		{"1.7.0-beta-rc.0", "probe-v1 probe-v2", false},
		{"1.7.0-beta-rc.1", "probe-v1 probe-v2", true},
		{"1.7.0-beta-rc.10", "probe-v1", true},
		{"1.7.0", "probe-v1", true},
		{"1.7.0", "probe-v10 probe-v2", false},
		{"1.8.0", "proxy", false},
	} {
		d := NewGNBDriver(42)
		d.Binary = "fixture-gnb"
		d.Exec = func(bin string, args ...string) ([]byte, error) {
			if bin != d.Binary || len(args) != 1 || args[0] != "--version" {
				t.Fatalf("unexpected invocation: %s %v", bin, args)
			}
			return []byte("GNB version " + tc.version + "  protocol version 1.7.0\r\nFeatures: " + tc.features + "\r\n"), nil
		}
		if err := d.CheckNativeProbe(); (err == nil) != tc.want {
			t.Errorf("%s %s: %v", tc.version, tc.features, err)
		}
	}
}
