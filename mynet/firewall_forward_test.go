package mynet

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestForwardArtifact(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "scripts")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, forwardFile)
	if err := syncForwardArtifact(home, "gnb_tun", "ens5"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("no administrator opt-in")
	}
	if err := os.WriteFile(path, []byte("unmanaged"), 0600); err != nil {
		t.Fatal(err)
	}
	if syncForwardArtifact(home, "gnb_tun", "ens5") == nil {
		t.Fatal("unowned file")
	}
	if err := os.WriteFile(path, []byte(forwardOwner), 0600); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{"gnb_tun_srv", "eth0"}, {"gnb_tun", "ens5"}, {"gnb_tun", "ens5"}, {"", ""}} {
		if err := syncForwardArtifact(home, pair[0], pair[1]); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		if strings.Contains(s, "flush ruleset") || strings.Contains(s, "flush chain inet filter forward") || strings.Count(s, "flush chain inet filter mynet_forward_v1") != 1 {
			t.Fatal(s)
		}
		if pair[0] == "" {
			if strings.Contains(s, "accept") {
				t.Fatal(s)
			}
			continue
		}
		if strings.Count(s, "counter accept") != 2 || strings.Count(s, fmt.Sprintf("%q", pair[0])) != 3 || strings.Count(s, fmt.Sprintf("%q", pair[1])) != 2 || !strings.Contains(s, "fib saddr oifname") || !strings.Contains(s, "ct state { established, related }") {
			t.Fatal(s)
		}
		if pair[0] == "gnb_tun" && strings.Contains(s, "gnb_tun_srv") {
			t.Fatal("stale binding")
		}
	}
	for _, bad := range []string{"ens5", "bad*", "x;drop"} {
		if _, err := forwardArtifact(bad, "ens5"); err == nil {
			t.Fatal(bad)
		}
	}
}
func TestForwardLegacyDrop(t *testing.T) {
	const chain = `{"chain":{"family":"inet","table":"filter","name":"forward","hook":"forward","policy":"drop"}}`
	rules := []string{chain}
	for _, dev := range []string{"wg_exit", "gnb_tun_srv"} {
		for _, k := range []string{"iifname", "oifname"} {
			rules = append(rules, fmt.Sprintf(`{"rule":{"family":"inet","table":"filter","chain":"forward","expr":[{"match":{"op":"==","left":{"meta":{"key":%q}},"right":%q}},{"accept":null}]}}`, k, dev))
		}
	}
	raw := `{"nftables":[` + strings.Join(rules, ",") + `]}`
	check := func(s string) bool { return staleForwardBindings([]byte(s), "gnb_tun", "ens5") }
	if !check(raw) {
		t.Fatal("missed stale host rules")
	}
	for _, s := range []string{strings.ReplaceAll(raw, "gnb_tun_srv", "gnb_tun"), strings.ReplaceAll(raw, "gnb_tun_srv", "gnb*"), strings.ReplaceAll(raw, "drop", "accept"), strings.ReplaceAll(raw, "accept", "jump"), "invalid"} {
		if check(s) {
			t.Fatal(s)
		}
	}
}
