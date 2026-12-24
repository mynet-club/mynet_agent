package endpoint

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseConfigExtractsV3Summary(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "utcd.conf")
	stateDir := filepath.Join(dir, "state")
	content := `# UTC single config (v3)
config_version = 3
state_dir = ` + stateDir + `
edge_candidates = edge-a:4433, edge-b:4433
peer.n182.transport_id = 1234567890123456
peer.n182.udp_bind = 127.0.0.1:19001
peer.n182.udp_target = 127.0.0.1:9001
peer.n178.transport_id = 2345678901234567
peer.n178.udp_bind = 127.0.0.1:19002
peer.n178.udp_target = 127.0.0.1:9002
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	summary, err := ParseConfig(path)
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	if summary.ConfigVersion != 3 {
		t.Fatalf("want config_version=3, got %d", summary.ConfigVersion)
	}
	if summary.StateDir != stateDir {
		t.Fatalf("unexpected state_dir: %q", summary.StateDir)
	}
	if len(summary.EdgeCandidates) != 2 || summary.EdgeCandidates[0] != "edge-a:4433" {
		t.Fatalf("unexpected edge_candidates: %+v", summary.EdgeCandidates)
	}
	if len(summary.Peers) != 2 {
		t.Fatalf("want 2 peers, got %d", len(summary.Peers))
	}
	if summary.Peers[0].Name != "n178" || summary.Peers[0].TransportID != 2345678901234567 {
		t.Fatalf("peers should be sorted by name: %+v", summary.Peers)
	}
	if summary.Peers[1].Name != "n182" || summary.Peers[1].TransportID != 1234567890123456 ||
		summary.Peers[1].UDPBind != "127.0.0.1:19001" || summary.Peers[1].UDPTarget != "127.0.0.1:9001" {
		t.Fatalf("unexpected peer[1]: %+v", summary.Peers[1])
	}
}

func TestLoadRefsRenderAndWriteV3Config(t *testing.T) {
	dir := t.TempDir()
	refsPath := filepath.Join(dir, "utcd.refs")
	stateDir := "/var/lib/mynet/utc"
	refsContent := "identity_ref=" + filepath.Join(dir, "id.ref") + "\n" +
		"trust_ref=" + filepath.Join(dir, "tr.ref") + "\n" +
		"material_ref=" + filepath.Join(dir, "mat.ref") + "\n" +
		"state_dir=" + stateDir + "\n" +
		"edge_candidates=edge-a:4433\n"
	if err := os.WriteFile(refsPath, []byte(refsContent), 0o600); err != nil {
		t.Fatal(err)
	}
	refs, err := LoadRefs(refsPath)
	if err != nil {
		t.Fatalf("LoadRefs failed: %v", err)
	}
	rendered, err := RenderV3Config(refs, []string{"edge-b:4433", "edge-c:4433"}, []PeerSummary{
		{Name: "peer_102", TransportID: 102},
		{Name: "peer_101", TransportID: 101},
	})
	if err != nil {
		t.Fatalf("RenderV3Config failed: %v", err)
	}
	outPath := filepath.Join(dir, "utcd.conf")
	if err := WriteConfigAtomic(outPath, rendered); err != nil {
		t.Fatalf("WriteConfigAtomic failed: %v", err)
	}
	parsed, err := ParseConfig(outPath)
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	if parsed.ConfigVersion != 3 || len(parsed.EdgeCandidates) != 2 || parsed.EdgeCandidates[0] != "edge-b:4433" {
		t.Fatalf("unexpected parsed summary: %+v", parsed)
	}
	if len(parsed.Peers) != 2 || parsed.Peers[0].Name != "peer_101" || parsed.Peers[0].UDPBind != "127.0.0.1:19100" || parsed.Peers[0].UDPTarget != "127.0.0.1:9016" {
		t.Fatalf("unexpected parsed peers: %+v", parsed.Peers)
	}
	if err := WriteConfigAtomic(filepath.Join(dir, "utc.conf"), rendered); err == nil {
		t.Fatal("expected utc.conf basename collision to be rejected")
	}
}

func TestResolveLocalGNBUDPTarget(t *testing.T) {
	home := t.TempDir()
	if got := ResolveLocalGNBUDPTarget(home); got != "127.0.0.1:9016" {
		t.Fatalf("missing node.conf fallback = %q, want 127.0.0.1:9016", got)
	}
	nodeDir := filepath.Join(home, "conf", "online", "3764021915150630")
	if err := os.MkdirAll(nodeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nodeDir, "node.conf"), []byte("nodeid 3764021915150630\nlisten 0.0.0.0:9025\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ResolveLocalGNBUDPTarget(home); got != "127.0.0.1:9025" {
		t.Fatalf("host:port listen = %q, want 127.0.0.1:9025", got)
	}
	if err := os.WriteFile(filepath.Join(nodeDir, "node.conf"), []byte("nodeid 3764021915150630\nlisten 9030\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ResolveLocalGNBUDPTarget(home); got != "127.0.0.1:9030" {
		t.Fatalf("bare port listen = %q, want 127.0.0.1:9030", got)
	}
}

func TestPlatformRefPaths(t *testing.T) {
	for _, path := range []string{`C:\ProgramData\My Net\identity.ref`, "D:/MyNet/trust.ref"} {
		if err := validatePlatformRef("identity_ref", path, true); err != nil {
			t.Error(err)
		}
		if validatePlatformRef("identity_ref", path, false) == nil {
			t.Errorf("unexpected drive path on Unix: %s", path)
		}
	}
	for _, path := range []string{`C:relative`, `C:\a/..\b`, `C:\a\UTC.CONF`, `C:\a.\b`, `C:\a\.. \b`, `C://a`, `/relative`} {
		if validatePlatformRef("identity_ref", path, true) == nil {
			t.Errorf("unexpected Windows path: %s", path)
		}
	}
}

func TestV3PinnedCandidates(t *testing.T) {
	refs := Refs{IdentityRef: "/a", TrustRef: "/b", MaterialRef: "/c", StateDir: "/d"}
	peers := []PeerSummary{{Name: "n2", TransportID: 20}}
	for i := 0; i < 8; i++ {
		refs.EdgeCandidates = append(refs.EdgeCandidates, "ctrl"+string(rune('a'+i))+":443")
		refs.EdgeCandidatePins = append(refs.EdgeCandidatePins, strings.Repeat(string(rune('1'+i)), 64))
	}
	body, err := RenderV3Config(refs, nil, peers)
	if err != nil || !strings.Contains(body, "edge_candidate_pins="+strings.Join(refs.EdgeCandidatePins, ",")+"\n") {
		t.Fatalf("pin order: %v", err)
	}
	for _, pin := range []string{"", strings.Repeat("a", 63), strings.Repeat("z", 64), strings.Repeat("0", 64)} {
		if _, err := RenderV3ControlConfig(refs, []string{"ctrl:443"}, []string{pin}, peers); err == nil {
			t.Fatal("invalid pin accepted")
		}
	}
	if _, err := RenderV3ControlConfig(refs, nil, []string{refs.EdgeCandidatePins[0]}, peers); err == nil {
		t.Fatal("orphan pin accepted")
	}
}

func TestRenderV3ConfigPeerCapacity(t *testing.T) {
	refs := Refs{
		IdentityRef:    "/etc/mynet/utc/id.ref",
		TrustRef:       "/etc/mynet/utc/tr.ref",
		MaterialRef:    "/etc/mynet/utc/mat.ref",
		StateDir:       "/var/lib/mynet/utc",
		EdgeCandidates: []string{"ctrl-a:4433"},
	}
	dir := t.TempDir()
	for _, count := range []int{1, 2, 4, 8, 16, 32} {
		peers := make([]PeerSummary, 0, count)
		for i := 0; i < count; i++ {
			peers = append(peers, PeerSummary{
				Name:        "peer_" + string(rune('a'+(i/26))) + string(rune('a'+(i%26))),
				TransportID: uint64(1000 + i),
			})
		}
		rendered, err := RenderV3Config(refs, nil, peers)
		if err != nil {
			t.Fatalf("RenderV3Config(%d peers) failed: %v", count, err)
		}
		outPath := filepath.Join(dir, "utcd.conf")
		if err := WriteConfigAtomic(outPath, rendered); err != nil {
			t.Fatalf("WriteConfigAtomic(%d peers) failed: %v", count, err)
		}
		parsed, err := ParseConfig(outPath)
		if err != nil {
			t.Fatalf("ParseConfig(%d peers) failed: %v", count, err)
		}
		if len(parsed.Peers) != count {
			t.Fatalf("want %d parsed peers, got %d", count, len(parsed.Peers))
		}
	}

	overflow := make([]PeerSummary, 0, 33)
	for i := 0; i < 33; i++ {
		overflow = append(overflow, PeerSummary{
			Name:        "peer_" + string(rune('a'+(i/26))) + string(rune('a'+(i%26))),
			TransportID: uint64(2000 + i),
		})
	}
	if _, err := RenderV3Config(refs, nil, overflow); err == nil {
		t.Fatal("expected 33 peers to be rejected")
	}
}

func TestRenderPreservesExistingBindings(t *testing.T) {
	refs := Refs{IdentityRef: "/a", TrustRef: "/b", MaterialRef: "/c", StateDir: "/d"}
	peers := []PeerSummary{{Name: "new", TransportID: 101}, {Name: "old", TransportID: 102, UDPBind: "127.0.0.1:19100"}}
	body, err := RenderV3Config(refs, []string{"ctrl:443"}, peers)
	if err != nil || !strings.Contains(body, "peer.new.udp_bind=127.0.0.1:19101") || !strings.Contains(body, "peer.old.udp_bind=127.0.0.1:19100") {
		t.Fatal("conflicting bind", err)
	}
	peers[0].UDPBind = peers[1].UDPBind
	if _, err := RenderV3Config(refs, []string{"ctrl:443"}, peers); err == nil {
		t.Fatal("explicit conflict ignored")
	}
}
