package endpoint

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRenderV3ConfigWithWGProtocol(t *testing.T) {
	refs := Refs{
		IdentityRef: "/etc/mynet/utc/identity.conf",
		TrustRef:    "/etc/mynet/utc/trust.conf",
		MaterialRef: "/etc/mynet/utc/material.conf",
		StateDir:    "/var/lib/mynet-utc/utcd",
	}
	rendered, err := RenderV3Config(refs, []string{"47.96.120.251:19447"}, []PeerSummary{
		{
			Name:        "wg_exit",
			TransportID: 8283289760467957,
			Protocol:    "wg",
			UDPBind:     "127.0.0.1:19105",
			UDPTarget:   "127.0.0.1:51820",
		},
	})
	if err != nil {
		t.Fatalf("RenderV3Config failed: %v", err)
	}
	if !strings.Contains(rendered, "peer.wg_exit.protocol=wg\n") {
		t.Fatalf("expected protocol=wg in rendered config:\n%s", rendered)
	}
	tmp := filepath.Join(t.TempDir(), "utcd.conf")
	if err := WriteConfigAtomic(tmp, rendered); err != nil {
		t.Fatalf("WriteConfigAtomic failed: %v", err)
	}
	parsed, err := ParseConfig(tmp)
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	if len(parsed.Peers) != 1 || parsed.Peers[0].Protocol != "wg" {
		t.Fatalf("unexpected parsed peers: %+v", parsed.Peers)
	}
}

func TestBuildWGSetEndpointArgsFailOpen(t *testing.T) {
	b := WGPeerBinding{
		Interface:      "wg_exit",
		PublicKey:      "Sx5hAY4RxM0YtlS5xTpEHaOwtBEBp34s55Bh6bGoVV8=",
		UTCBind:        "127.0.0.1:19105",
		DirectEndpoint: "18.141.199.14:51820",
	}
	upArgs, err := BuildWGSetEndpointArgs(b, true)
	if err != nil {
		t.Fatalf("bridgeUp=true error: %v", err)
	}
	wantUp := []string{"set", "wg_exit", "peer", b.PublicKey, "endpoint", "127.0.0.1:19105"}
	if !reflect.DeepEqual(upArgs, wantUp) {
		t.Fatalf("got %v, want %v", upArgs, wantUp)
	}
	downArgs, err := BuildWGSetEndpointArgs(b, false)
	if err != nil {
		t.Fatalf("bridgeUp=false error: %v", err)
	}
	wantDown := []string{"set", "wg_exit", "peer", b.PublicKey, "endpoint", "18.141.199.14:51820"}
	if !reflect.DeepEqual(downArgs, wantDown) {
		t.Fatalf("got %v, want %v", downArgs, wantDown)
	}
}

func TestRunDoctorDetectsMissingStateDirAndTargetMismatch(t *testing.T) {
	dir := t.TempDir()
	nodeDir := filepath.Join(dir, "conf", "online", "3764021915150630")
	if err := os.MkdirAll(nodeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nodeDir, "node.conf"), []byte("listen 9016\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	missingState := filepath.Join(dir, "missing-utcd-state")
	confPath := filepath.Join(dir, "utcd.conf")
	conf := "config_version=3\n" +
		"state_dir=" + missingState + "\n" +
		"edge_candidates=47.96.120.251:19447\n" +
		"peer.n178.transport_id=3722810996882027\n" +
		"peer.n178.udp_bind=127.0.0.1:19100\n" +
		"peer.n178.udp_target=127.0.0.1:19200\n"
	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	report := RunDoctor(confPath, dir)
	if report.Healthy {
		t.Fatalf("expected unhealthy doctor report, got %+v", report)
	}
}
