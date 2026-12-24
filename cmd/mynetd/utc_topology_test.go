package main

import (
	"testing"

	"github.com/mynet-club/mynet_agent/mynet/utc/endpoint"
	"github.com/mynet-club/mynet_agent/mynet/utc/provision"
	"github.com/mynet-club/mynet_agent/mynetd/localapi"
)

func TestUTCApprovedAdditions(t *testing.T) {
	st := localapi.UTCLocalStatus{Enabled: true, Configured: true, RefsReady: true, Running: true, Peers: []localapi.UTCPeerState{{Name: "keep", TransportID: 2, UDPBind: "127.0.0.1:19100", UDPTarget: "127.0.0.1:9016"}}}
	cfg := provision.Topology{Node: "1", Transport: "1", Peers: []provision.Peer{{Name: "add", ID: 3}, {Name: "old", ID: 2}}}
	enabled := []provision.Effective{{ID: "1", Enabled: true}, {ID: "3", Enabled: true}}
	intents, err := endpoint.LoadPairIntents(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	req, changed := approvedAdditions(st, cfg, enabled, intents)
	if !changed || len(req.Peers) != 2 || req.Peers[0].Name != "keep" || req.Peers[0].UDPBind != "127.0.0.1:19100" || req.Peers[1].UDPBind != "" {
		t.Fatal("incorrect additive sync")
	}
	if _, changed = approvedAdditions(st, cfg, enabled[:1], intents); changed {
		t.Fatal("disabled peer added")
	}
	st.Enabled = false
	if _, changed = approvedAdditions(st, cfg, enabled, intents); changed {
		t.Fatal("local opt out ignored")
	}
	st.Enabled = true
	if _, err = intents.Set(3, false, 1); err != nil {
		t.Fatal(err)
	}
	if _, changed = approvedAdditions(st, cfg, enabled, intents); changed {
		t.Fatal("peer opt out ignored")
	}
	if _, err = intents.Set(3, true, 2); err != nil {
		t.Fatal(err)
	}
	cfg.Peers = cfg.Peers[:1]
	if _, changed = approvedAdditions(st, cfg, enabled, intents); changed {
		t.Fatal("incomplete snapshot overwrote config")
	}
}
