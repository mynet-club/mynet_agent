package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/mynetd/localapi"
)

func TestIsGlobalUnicastIPv6(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"240e:3b4:1111:2200::1", true},
		{"2001:db8::1", true},
		{"fe80::1", false},
		{"fc00::1", false},
		{"fd12:3456::1", false},
		{"::1", false},
		{"192.168.1.1", false},
	}
	for _, tc := range cases {
		got := isGlobalUnicastIPv6(net.ParseIP(tc.ip))
		if got != tc.want {
			t.Fatalf("isGlobalUnicastIPv6(%q) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestOpenWrtFirewallSync(t *testing.T) {
	var ran []string
	runner := func(name string, args ...string) error {
		ran = append(ran, name+" "+strings.Join(args, " "))
		return nil
	}

	managed, err := syncOpenWrtUTCRelayFirewall(true, 19447, func() bool { return false }, runner)
	if err != nil || managed || len(ran) != 0 {
		t.Fatalf("non-OpenWrt should no-op: managed=%v err=%v ran=%v", managed, err, ran)
	}

	managed, err = syncOpenWrtUTCRelayFirewall(true, 19447, func() bool { return true }, runner)
	if err != nil || !managed {
		t.Fatalf("OpenWrt enable failed: managed=%v err=%v", managed, err)
	}
	joined := strings.Join(ran, "\n")
	if !strings.Contains(joined, "uci set firewall.mynet_utc_relay.dest_port=19447") ||
		!strings.Contains(joined, "/etc/init.d/firewall reload") {
		t.Fatalf("unexpected uci commands:\n%s", joined)
	}

	ran = nil
	managed, err = syncOpenWrtUTCRelayFirewall(false, 19447, func() bool { return true }, runner)
	if err != nil || managed {
		t.Fatalf("OpenWrt disable failed: managed=%v err=%v", managed, err)
	}
	joined = strings.Join(ran, "\n")
	if !strings.Contains(joined, "uci -q delete firewall.mynet_utc_relay") {
		t.Fatalf("expected delete rule command, got:\n%s", joined)
	}
}

func TestUTCRelayEndpointWatchDebounceAndPatchConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "edge.conf")
	if err := os.WriteFile(cfgPath, []byte("role = data\nlisten_endpoint = [::]:19447\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	egress := &egressIPCache{}
	egress.Update("203.0.113.10")

	curV6 := "240e:3b4:1111:2200::1"
	var reported []string

	m := &utcRelayManager{
		parent:     context.Background(),
		statePath:  filepath.Join(dir, "utc_relay_state.json"),
		configPath: cfgPath,
		state: utcRelayState{
			Enabled:          true,
			EdgeID:           10001,
			ListenPort:       19447,
			BandwidthMbps:    15,
			MaxPairs:         8,
			IPv4ExternalPort: 29447,
		},
		egressIP:   egress,
		detectIPv6: func() string { return curV6 },
		isOpenWrt:  func() bool { return false },
		endpointReporter: func(_ context.Context, edgeID uint64, v6Ep, v4Ep string) error {
			reported = append(reported, joinNonEmpty(",", v6Ep, v4Ep))
			return nil
		},
	}

	st, err := m.Configure(localapi.UTCRelayConfigRequest{BandwidthMbps: 25})
	if err != nil {
		t.Fatalf("Configure failed: %v", err)
	}
	if st.BandwidthMbps != 25 {
		t.Fatalf("BandwidthMbps = %d, want 25", st.BandwidthMbps)
	}
	raw, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(raw), "role = data") || !strings.Contains(string(raw), "limits.bandwidth_mbps = 25") {
		t.Fatalf("edge.conf missing updated bandwidth_mbps:\n%s", string(raw))
	}

	var pending string
	var since time.Time
	t0 := time.Now()
	m.stepEndpointWatch(context.Background(), t0, &pending, &since)
	if len(reported) != 0 {
		t.Fatalf("should debounce before 5s, got %v", reported)
	}
	m.stepEndpointWatch(context.Background(), t0.Add(6*time.Second), &pending, &since)
	if len(reported) != 1 || reported[0] != "[240e:3b4:1111:2200::1]:19447,203.0.113.10:29447" {
		t.Fatalf("unexpected reported endpoints: %v", reported)
	}

	m.stepEndpointWatch(context.Background(), t0.Add(20*time.Second), &pending, &since)
	if len(reported) != 1 {
		t.Fatalf("should not re-report unchanged endpoint: %v", reported)
	}

	curV6 = "240e:3b4:1111:3300::9"
	m.stepEndpointWatch(context.Background(), t0.Add(30*time.Second), &pending, &since)
	m.stepEndpointWatch(context.Background(), t0.Add(36*time.Second), &pending, &since)
	if len(reported) != 2 || reported[1] != "[240e:3b4:1111:3300::9]:19447,203.0.113.10:29447" {
		t.Fatalf("expected second report after IPv6 drift, got %v", reported)
	}
}
