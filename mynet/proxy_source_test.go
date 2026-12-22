package mynet

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/shared"
	"github.com/mynet-club/mynet_agent/shared/domain"
)

func sourceFixture(t *testing.T) (*shared.SystemSnapshot, *domain.ProxyPolicy, ProxyRuntime) {
	t.Helper()
	t.Setenv("MYNET_HOME", t.TempDir())
	s := snapNft()
	s.OS = "linux"
	p := mustPolicy(t, "domestic", "whitelist")
	p.Split.IPList = nil
	a := &domain.SourceACL{Enabled: true, LAN: []string{"lan0"}, Rules: []domain.SourceRule{
		{Action: "deny", Groups: []domain.SourceGroup{{Addresses: []string{"192.0.2.5"}}}},
		{Action: "direct", Groups: []domain.SourceGroup{{Addresses: []string{"192.0.2.4"}}}},
		{Action: "proxy", Groups: []domain.SourceGroup{{Addresses: []string{"192.0.2.2", "192.0.2.8"}, MACs: []string{"02:00:00:00:00:02"}}, {Nodes: []string{"42"}}}},
		{Action: "blacklist", Groups: []domain.SourceGroup{{Addresses: []string{"192.0.2.3"}}}},
		{Action: "whitelist", All: true},
	}}
	return s, p, ProxyRuntime{TunDevice: "tun0", SourceACL: a, SourceNodes: map[string]string{"42": "10.8.0.42"}}
}

func TestSourceValidation(t *testing.T) {
	s, p, rt := sourceFixture(t)
	if err := validateSourceRuntime(s, p, rt); err != nil {
		t.Fatal(err)
	}
	if err := validateSourceRuntime(snapIpt(), p, rt); err == nil {
		t.Fatal("unsupported backend")
	}
	p.FullTunnel = true
	if validateSourceRuntime(s, p, rt) == nil {
		t.Fatal("main default route conflict")
	}
	p.FullTunnel = false
	delete(rt.SourceNodes, "42")
	if validateSourceRuntime(s, p, rt) == nil {
		t.Fatal("missing node broadened rule")
	}
	for _, osName := range []string{"windows", "darwin"} {
		s.OS = osName
		if sourceActive(s, p, rt) || len(proxyClientCmds(s, p, rt)) != 0 {
			t.Fatal("PC changed")
		}
	}
	s.OS = "linux"
	for _, r := range []domain.SourceRule{
		{Action: "deny"}, {Action: "none", All: true}, {Action: "direct", Groups: []domain.SourceGroup{{}}},
		{Action: "direct", Groups: []domain.SourceGroup{{Addresses: []string{"0.0.0.0/0"}}}},
		{Action: "deny", Groups: []domain.SourceGroup{{MACs: []string{"01:11:22:33:44:55"}}}},
		{Action: "proxy", Groups: []domain.SourceGroup{{Nodes: []string{"123\n"}}}},
	} {
		rt.SourceACL.Rules = []domain.SourceRule{r}
		if rt.SourceACL.Validate() == nil {
			t.Fatalf("accepted %#v", r)
		}
	}
}

func TestSourceOverlay(t *testing.T) {
	env := &domain.BundleEnvelope{Node: domain.NodeRef{ID: "1"}, Gnb: &domain.GnbIntent{Nodes: []domain.GnbNode{
		{NodeID: "1", TunAddress: "10.1.0.1"}, {NodeID: "2", TunAddress: "10.1.0.2/24"}, {NodeID: "3", TunAddress: "10.1.0.3"}, {NodeID: "4", TunAddress: "10.1.0.3"},
	}}}
	got := sourceNodeIPs(env)
	if got["1"] != "" || got["2"] != "10.1.0.2" || got["3"] != "" || got["4"] != "" {
		t.Fatal(got)
	}
	env.WireGuard = &domain.WireGuardIntent{Peers: []domain.WgPeer{{BusinessNodeID: "42", AllowedIPs: []string{"0.0.0.0/0", "10.8.0.42/32"}}}}
	if sourceNodeIPs(env)["42"] != "10.8.0.42" {
		t.Fatal("WG peer")
	}
}

func TestSourceOrder(t *testing.T) {
	s, p, rt := sourceFixture(t)
	b, _ := SplitNftCmds(proxyAllCmds(s, p, rt))
	for _, want := range []string{"ct direction reply return", `iifname "tun0" ip saddr { 10.8.0.42 }`, "ether saddr", "ip daddr @mynet_proxy", "goto src_white", "goto src_black", "counter drop"} {
		if !strings.Contains(b, want) {
			t.Fatalf("missing %s: %s", want, b)
		}
	}
	if strings.Contains(b, "hook output") || strings.Index(b, "192.0.2.5") > strings.Index(b, "192.0.2.4") {
		t.Fatal(b)
	}
}

func TestSourceRejectedBatchKeepsReplay(t *testing.T) {
	h := t.TempDir()
	if err := WriteFirewallProxyArtifact(h, "old"); err != nil {
		t.Fatal(err)
	}
	if err := installSourceBatch(h, "bad", func([]string, string) (string, error) { return "", os.ErrInvalid }); err == nil {
		t.Fatal("expected failure")
	}
	data, _ := os.ReadFile(FirewallProxyNftPath(h))
	entries, _ := os.ReadDir(filepath.Join(h, "scripts"))
	if string(data) != "old" || len(entries) != 1 {
		t.Fatal("lost old batch")
	}
}

func TestSourceThreeLayerPrecedence(t *testing.T) {
	s, p, rt := sourceFixture(t)
	batch, _ := SplitNftCmds(proxyAllCmds(s, p, rt))

	// 两个智能链（src_white / src_black）必须先判强直连、再判强代理、最后落回默认基线 @mynet_proxy
	for _, chain := range []string{"src_white", "src_black"} {
		prefix := "add rule ip mynet_proxy " + chain + " "
		var lines []string
		for _, line := range strings.Split(batch, "\n") {
			if strings.HasPrefix(line, prefix) {
				lines = append(lines, line)
			}
		}
		seg := strings.Join(lines, "\n")
		tokens := []string{
			"ip daddr @mynet_force_direct goto src_direct",
			"ip daddr @mynet_force_direct_dyn goto src_direct",
			"ip daddr @mynet_force_proxy goto src_proxy",
			"ip daddr @mynet_force_proxy_dyn goto src_proxy",
			"@mynet_proxy",
		}
		prev := -1
		for _, tok := range tokens {
			idx := strings.Index(seg, tok)
			if idx < 0 {
				t.Fatalf("%s missing %q:\n%s", chain, tok, seg)
			}
			if idx <= prev {
				t.Fatalf("%s wrong order for %q:\n%s", chain, tok, seg)
			}
			prev = idx
		}
	}
}
