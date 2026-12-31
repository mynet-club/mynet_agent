package bundle

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

func friendLANEnvelope(node, generation string, policy bool, friendLANRoute bool) []byte {
	lanRoutes := []domain.GnbRoute{}
	if friendLANRoute {
		lanRoutes = append(lanRoutes, domain.GnbRoute{NodeID: "2002", Prefix: "192.168.41.0/24"})
	}
	lanRoutes = append(lanRoutes, domain.GnbRoute{NodeID: "2002", Prefix: "10.92.0.2/32"})
	lanRoutes = append(lanRoutes, domain.GnbRoute{NodeID: "3003", Prefix: "192.168.70.0/24"})
	var friend *domain.FriendLANPolicy
	if policy {
		friend = &domain.FriendLANPolicy{Stamp: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Peers: []domain.FriendLANPeer{{
			NodeID: "2002", Host: "10.92.0.2/32", Allow: []string{}, Receive: []string{}, Issue: []string{}, Accept: []string{},
		}}}
	}
	networkRoutes := []domain.OsRoute{
		{Prefix: "10.92.0.1/32", Dev: "gnb_tun"},
		{Prefix: "10.92.0.2/32", Dev: "gnb_tun"},
		{Prefix: "192.168.70.0/24", Dev: "gnb_tun"},
	}
	if friendLANRoute {
		networkRoutes = append(networkRoutes, domain.OsRoute{Prefix: "192.168.41.0/24", Dev: "gnb_tun"})
	}
	env := domain.BundleEnvelope{
		SchemaVersion: 2,
		Generation:    generation,
		Node:          domain.NodeRef{ID: node, Interface: "gnb_tun"},
		Driver:        domain.VPNDriverType("gnb"),
		Network:       domain.NetworkIntent{Routes: networkRoutes},
		Gnb: &domain.GnbIntent{
			Identity:  domain.GnbIdentity{NodeID: node},
			FriendLAN: friend,
			Nodes: []domain.GnbNode{{NodeID: node, TunAddress: "10.92.0.1/32"},
				{NodeID: "2002", TunAddress: "10.92.0.2/32"}, {NodeID: "3003", TunAddress: "10.92.0.3/32"}},
			Routes: lanRoutes,
		},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		panic(err)
	}
	return raw
}

func TestRememberRetiredLANTracksOnlyRemovedFriendPrefix(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(path, friendLANEnvelope("1001", "rev-20261228120000-1001-001", false, true), 0600); err != nil {
		t.Fatal(err)
	}
	newBundle := friendLANEnvelope("1001", "rev-20261228120001-1001-001", true, false)
	if err := rememberRetiredLAN(path, newBundle); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path + ".retired-lan")
	if err != nil {
		t.Fatal(err)
	}
	var retired RetiredLAN
	if err := json.Unmarshal(raw, &retired); err != nil {
		t.Fatal(err)
	}
	if retired.Node != "1001" || retired.Device != "gnb_tun" || !reflect.DeepEqual(retired.Prefixes, []string{"192.168.41.0/24"}) {
		t.Fatalf("retired=%+v, want only the old friend LAN prefix", retired)
	}
	// The new bundle retained both this node's host and an unrelated peer route.
	var current domain.BundleEnvelope
	if err := json.Unmarshal(newBundle, &current); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"10.92.0.1/32", "10.92.0.2/32", "192.168.70.0/24"} {
		found := false
		for _, r := range current.Network.Routes {
			found = found || r.Prefix == prefix
		}
		if !found {
			t.Fatalf("new network route %s was lost", prefix)
		}
	}
}

func TestRememberRetiredLANRejectsOlderGeneration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(path, friendLANEnvelope("1001", "rev-20261228120005-1001-001", false, true), 0600); err != nil {
		t.Fatal(err)
	}
	err := rememberRetiredLAN(path, friendLANEnvelope("1001", "rev-20261228120004-1001-001", true, false))
	if err == nil {
		t.Fatal("stale friend-policy generation must be rejected")
	}
	if _, err := os.Stat(path + ".retired-lan"); !os.IsNotExist(err) {
		t.Fatalf("stale bundle created retirement state: %v", err)
	}
}

func TestRememberRetiredLANSwitchNodeKeepsExistingQueueUntouched(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(path, friendLANEnvelope("1001", "rev-20261228120000-1001-001", false, true), 0600); err != nil {
		t.Fatal(err)
	}
	queue := []byte(`{"Node":"1001","Device":"gnb_tun","Prefixes":["192.168.11.0/24"]}`)
	if err := os.WriteFile(path+".retired-lan", queue, 0600); err != nil {
		t.Fatal(err)
	}
	if err := rememberRetiredLAN(path, friendLANEnvelope("2001", "rev-20261228120001-2001-001", true, false)); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path + ".retired-lan")
	if err != nil || string(after) != string(queue) {
		t.Fatalf("node switch changed old queue: %s err=%v", after, err)
	}
}

func TestRetireFriendLANHostOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bundle.json")
	var prev domain.BundleEnvelope
	if err := json.Unmarshal(friendLANEnvelope("1001", "rev-20261228120004-1001-001", true, false), &prev); err != nil {
		t.Fatal(err)
	}
	const dst = "192.168.41.53/32"
	prev.Gnb.FriendLAN.Peers[0].Receive = []string{dst}
	prev.Network.Routes = append(prev.Network.Routes, domain.OsRoute{Prefix: dst, Dev: prev.Node.Interface})
	raw, _ := json.Marshal(prev)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := rememberRetiredLAN(path, friendLANEnvelope("1001", "rev-20261228120005-1001-001", true, false)); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path + ".retired-lan")
	var got RetiredLAN
	if err != nil || json.Unmarshal(data, &got) != nil || !reflect.DeepEqual(got.Prefixes, []string{dst}) {
		t.Fatalf("%s %v", data, err)
	}
}
