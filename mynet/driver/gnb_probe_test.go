package driver

import (
	"github.com/mynet-club/mynet_agent/shared/domain"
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
