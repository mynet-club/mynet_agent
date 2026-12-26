package gateway

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/gateway/probecoord"
	"github.com/mynet-club/mynet_agent/shared/probe"
)

func TestProbeGrants(t *testing.T) {
	s := NewServer("", "")
	now := time.Now()
	path := filepath.Join(t.TempDir(), "index.policy")
	keys := []probecoord.Key{{Tenant: 1, Network: 2, Node: 3}, {Tenant: 1, Network: 2, Node: 4}}
	for _, k := range keys {
		node := strconv.FormatUint(k.Node, 10)
		s.Registry().Register(node)
		s.Registry().MarkVerified(node)
		s.Probes.Beat(k, true, false, now)
	}
	grant := Grant{Tenant: 1, Network: 2, A: 3, B: 4, Until: now.Unix() + 60}
	check := func(want int, grants ...Grant) {
		t.Helper()
		if err := s.publishProbe(grants, path, now); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil || strings.Count(string(data), "\n") != want+1 {
			t.Fatalf("policy %q %v", data, err)
		}
		for _, k := range keys {
			var p probe.Policy
			if err := json.Unmarshal([]byte(s.nodePolicy(k, now)), &p); err != nil || len(p.Pairs) != want {
				t.Fatal("client policy", err, p)
			}
		}
	}
	check(0)
	check(1, grant, grant)
	invalid := grant
	invalid.Network++
	check(0, invalid)
	invalid = grant
	invalid.Tenant++
	check(0, invalid)
	invalid = grant
	invalid.Until = now.Unix()
	check(0, invalid)
	s.Probes.Beat(probecoord.Key{Tenant: 1, Network: 3, Node: 4}, true, false, now)
	check(0, grant)
	s.Probes.Beat(keys[1], true, false, now)
	s.Registry().Unregister("4")
	check(0, grant)
	s.Registry().Register("4")
	check(0, grant)
	s.Registry().MarkVerified("4")
	check(1, grant)
	s.Probes.Beat(keys[1], false, false, now)
	check(0, grant)
	now = now.Add(probecoord.TTL)
	grant.Until = now.Unix() + 20
	s.Probes.Beat(keys[1], true, false, now)
	check(0, grant)
}
