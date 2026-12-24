package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/mynet-club/mynet_agent/mynet/utc/endpoint"
	"github.com/mynet-club/mynet_agent/mynet/utc/provision"
	"github.com/mynet-club/mynet_agent/mynetd/localapi"
	"github.com/mynet-club/mynet_agent/shared/domain"
)

func setupUTCActionFixture(t *testing.T, peers []endpoint.PeerSummary) (*utcManager, string) {
	t.Helper()
	home, err := os.MkdirTemp("/tmp", "p66utc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	t.Setenv("MYNET_HOME", home)
	dir := filepath.Join(home, "conf", "utc")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	identity := filepath.Join(dir, "identity.ref")
	trust := filepath.Join(dir, "trust.ref")
	material := filepath.Join(dir, "material.ref")
	state := filepath.Join(home, "state", "utc")
	for _, path := range []string{identity, trust, material} {
		if err := os.WriteFile(path, []byte("fixture=public\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	refs := endpoint.Refs{IdentityRef: identity, TrustRef: trust, MaterialRef: material, StateDir: state}
	refsPath := filepath.Join(dir, "utcd.refs")
	refsBody := "identity_ref=" + identity + "\ntrust_ref=" + trust + "\nmaterial_ref=" + material + "\nstate_dir=" + state + "\n"
	if err := os.WriteFile(refsPath, []byte(refsBody), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "utcd.conf")
	configBody, err := endpoint.RenderV3Config(refs, []string{"edge.example:4433"}, peers)
	if err != nil {
		t.Fatal(err)
	}
	if err := endpoint.WriteConfigAtomic(configPath, configBody); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MYNET_UTC_CONFIG", configPath)
	t.Setenv("MYNET_UTC_REFS", refsPath)
	return &utcManager{parent: context.Background()}, configPath
}

func TestRunUTCActionRejectsDifferentModeNode(t *testing.T) {
	mgr := &utcManager{parent: context.Background()}
	srv := localapi.NewServer(localapi.Config{})
	mode := &domain.ModeFile{Mode: domain.ModeOnline, Active: domain.ActiveTarget{TenantID: "tenant-a", NodeID: "202"}}
	out, err := mgr.runAction(context.Background(), srv, provision.Action{Operation: "sync", Node: "101"}, mode, func() bool { return true })
	if !errors.Is(err, provision.ErrAccount) || out.Applied {
		t.Fatalf("action for another mode node was accepted: outcome=%+v err=%v", out, err)
	}
}

func TestUTCActionApplyPreservesMultiplePeerUDPAndExcludesLocalOff(t *testing.T) {
	oldPeers := []endpoint.PeerSummary{
		{Name: "peer_102", TransportID: 102, UDPBind: "127.0.0.1:19102", UDPTarget: "127.0.0.1:9012"},
		{Name: "peer_103", TransportID: 103, UDPBind: "127.0.0.1:19103", UDPTarget: "127.0.0.1:9013"},
	}
	mgr, configPath := setupUTCActionFixture(t, oldPeers)
	intents, err := endpoint.LoadPairIntents(filepath.Dir(filepath.Dir(filepath.Dir(configPath))))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := intents.Set(103, false, 10); err != nil {
		t.Fatal(err)
	}
	cfg := provision.Topology{Node: "101", Transport: "101", Edges: []string{"edge.example:4433"}, Peers: []provision.Peer{
		{Name: "peer_102", ID: 102}, {Name: "peer_103", ID: 103}, {Name: "peer_104", ID: 104},
	}}
	host := utcActionHost{m: mgr, node: "101", current: func() bool { return true }}
	if err := host.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	status := mgr.Status()
	if len(status.Peers) != 2 || status.Peers[0].TransportID != 102 || status.Peers[1].TransportID != 104 {
		t.Fatalf("Apply did not preserve multi-peer topology or filter opted-out peer: %+v", status.Peers)
	}
	if status.Peers[0].UDPBind != "127.0.0.1:19102" || status.Peers[0].UDPTarget != "127.0.0.1:9012" {
		t.Fatalf("existing peer UDP endpoints were not retained: %+v", status.Peers[0])
	}
	if status.Peers[1].UDPBind == "127.0.0.1:19102" || status.Peers[1].UDPBind == "127.0.0.1:19103" {
		t.Fatalf("new peer inherited another peer's UDP bind: %+v", status.Peers[1])
	}
}

func TestUTCActionApplyExpiredSessionDoesNotWriteConfig(t *testing.T) {
	mgr, configPath := setupUTCActionFixture(t, []endpoint.PeerSummary{{Name: "peer_102", TransportID: 102}})
	before, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	host := utcActionHost{m: mgr, node: "101", current: func() bool {
		calls++
		return calls < 2
	}}
	err = host.Apply(provision.Topology{Node: "101", Transport: "101", Peers: []provision.Peer{{Name: "peer_102", ID: 102}}})
	if !errors.Is(err, provision.ErrAccount) {
		t.Fatalf("expired session accepted Apply: %v", err)
	}
	after, readErr := os.ReadFile(configPath)
	if readErr != nil || !bytes.Equal(before, after) {
		t.Fatalf("expired Apply wrote config: readErr=%v", readErr)
	}
}
