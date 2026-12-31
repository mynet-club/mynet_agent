package driver

import (
	"encoding/json"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Replay sanitized snapshots produced by FriendLanApiTest. No identities or keys.
func TestFriendLANAPIContract(t *testing.T) {
	dir := os.Getenv("MYNET_FRIEND_LAN_POLICY_DIR")
	if dir == "" {
		t.Skip("requires API snapshots")
	}
	for _, id := range []string{"2000000000000201", "2000000000000202"} {
		for _, stage := range []string{"host-ready", "host-ended"} {
			path := filepath.Join(dir, stage+"-"+id)
			raw, err := os.ReadFile(path + ".json")
			if err != nil {
				t.Fatal(err)
			}
			var s struct {
				Node   string                  `json:"node_id"`
				Hosts  []domain.GnbNode        `json:"hosts"`
				Routes []domain.GnbRoute       `json:"routes"`
				Policy *domain.FriendLANPolicy `json:"friend_lan"`
			}
			if err := json.Unmarshal(raw, &s); err != nil || s.Node != id || s.Policy == nil {
				t.Fatalf("invalid snapshot %s: %v", path, err)
			}
			g := &domain.GnbIntent{Identity: domain.GnbIdentity{NodeID: id}, Nodes: s.Hosts, Routes: s.Routes, FriendLAN: s.Policy}
			guard, err := renderFriendLAN(g)
			if err != nil {
				t.Fatal(err)
			}
			routes := RenderGNBRouteConf(g)
			if strings.Contains(routes, "192.168.41.0|") || strings.Contains(guard, "192.168.41.0/24") {
				t.Fatal("host grant widened")
			}
			if strings.Contains(routes, "|192.168.41.53|255.255.255.255") != (stage == "host-ready" && id == "2000000000000202") || strings.Contains(guard, "192.168.41.53/32") != (stage == "host-ready") {
				t.Fatal(routes, guard)
			}
			if err := os.WriteFile(path+".conf", []byte(guard+routes), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
}
