package driver

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

func friendLANFixture() *domain.GnbIntent {
	g := realIntent()
	g.Identity.NodeID = "1001"
	g.Nodes = []domain.GnbNode{
		{NodeID: "1001", TunAddress: "10.92.0.1/32"},
		{NodeID: "2002", TunAddress: "10.92.0.2/32"},
	}
	g.Routes = []domain.GnbRoute{{NodeID: "2002", Prefix: "10.92.0.2/32"}}
	g.FriendLAN = &domain.FriendLANPolicy{
		Stamp: strings.Repeat("a", 64),
		Peers: []domain.FriendLANPeer{{
			NodeID: "2002", Host: "10.92.0.2/32",
			Allow: []string{"192.168.41.0/24"}, Receive: []string{"192.168.42.0/24"},
		}},
	}
	return g
}

func TestFriendLANDecodeAndRender(t *testing.T) {
	raw := `{"schema_version":2,"generation":"rev-20261228120000-1001-001","node":{"id":"1001"},"driver":"gnb","gnb":{"identity":{"node_id":"1001","key_algorithm":"ed25519"},"nodes":[{"node_id":"1001","tun_address":"10.92.0.1/32"},{"node_id":"2002","tun_address":"10.92.0.2/32"}],"friend_lan":{"stamp":"` + strings.Repeat("a", 64) + `","peers":[{"node_id":"2002","host":"10.92.0.2/32","allow":["192.168.41.0/24"],"receive":["192.168.42.0/24"],"issue":[],"accept":[]}]}}}`
	env, err := domain.DecodeBundleEnvelope([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if env.Gnb == nil || env.Gnb.FriendLAN == nil || len(env.Gnb.FriendLAN.Peers) != 1 {
		t.Fatalf("friend_lan lost while decoding: %#v", env.Gnb)
	}
	rendered, err := renderFriendLAN(env.Gnb)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"#fl1:" + strings.Repeat("a", 64),
		"#fl1p:2002:h:10.92.0.2/32",
		"#fl1p:2002:a:192.168.41.0/24",
		"#fl1p:2002:r:192.168.42.0/24",
		"#fl1end:3",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered policy missing %q:\n%s", want, rendered)
		}
	}
}

func TestFriendLANRejectsInvalidPeerAndPrefix(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*domain.GnbIntent)
	}{
		{"public prefix", func(g *domain.GnbIntent) { g.FriendLAN.Peers[0].Receive = []string{"8.8.8.0/24"} }},
		{"host bits", func(g *domain.GnbIntent) { g.FriendLAN.Peers[0].Allow = []string{"192.168.41.1/24"} }},
		{"peer host mismatch", func(g *domain.GnbIntent) { g.FriendLAN.Peers[0].Host = "10.92.0.3/32" }},
		{"bad stamp", func(g *domain.GnbIntent) { g.FriendLAN.Stamp = "not-a-sha256" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := friendLANFixture()
			tt.mutate(g)
			if _, err := renderFriendLAN(g); err == nil {
				t.Fatal("invalid friend LAN policy was accepted")
			}
		})
	}
}

func TestFriendLANWriteIntentRevokesStaleGuardWithoutChangingOrdinaryRoutes(t *testing.T) {
	dir := t.TempDir()
	d := &GNBDriver{ConfDir: dir}
	g := friendLANFixture()
	if err := d.WriteIntent(g); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "route.conf")
	first, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(first), "#fl1p:2002:r:192.168.42.0/24") {
		t.Fatalf("friend policy not written: %v\n%s", err, first)
	}

	// Replacing the policy with nil must rewrite the complete route.conf and remove
	// the old guard rows while preserving the existing peer /32 and LAN route rows.
	g.FriendLAN = nil
	if err := d.WriteIntent(g); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := RenderGNBRouteConf(g)
	if string(got) != want {
		t.Fatalf("revoked guard did not rewrite cleanly\ngot:\n%s\nwant:\n%s", got, want)
	}
	if !strings.Contains(string(got), "2002|10.92.0.2|255.255.255.255") || strings.Contains(string(got), "#fl1") {
		t.Fatalf("ordinary peer route was lost or stale friend guard remained:\n%s", got)
	}
}

func TestFriendLANJSONRoundTripKeepsPolicyAbsentWhenNoFriends(t *testing.T) {
	g := friendLANFixture()
	g.FriendLAN = nil
	env := domain.BundleEnvelope{SchemaVersion: 2, Generation: "rev-20261228120000-1001-002", Gnb: g}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := domain.DecodeBundleEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	rendered, err := renderFriendLAN(decoded.Gnb)
	if err != nil || rendered != "" {
		t.Fatalf("no-friend bundle should produce no guard, got %q err=%v", rendered, err)
	}
}

func TestFriendLANHostRoutePreservesTunnel(t *testing.T) {
	g := friendLANFixture()
	g.FriendLAN.Peers[0].Receive = []string{"192.168.41.53/32"}
	g.Routes = append(g.Routes, domain.GnbRoute{NodeID: "2002", Prefix: "192.168.41.53/32"})
	got := RenderGNBRouteConf(g)
	if !strings.Contains(got, "2002|10.92.0.2|255.255.255.255\n2002|192.168.41.53|255.255.255.255\n") || strings.Contains(got, "192.168.41.0|") {
		t.Fatal(got)
	}
	g.FriendLAN.Peers[0].Receive = nil
	if strings.Contains(RenderGNBRouteConf(g), "192.168.41.53") {
		t.Fatal("stale host grant")
	}
}
