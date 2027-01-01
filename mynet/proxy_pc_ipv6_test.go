package mynet

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPCIPv6GuardRollback(t *testing.T) {
	for _, rejectGuard := range []bool{true, false} {
		h := newSessionHarness(t)
		h.fail = !rejectGuard
		var calls []bool
		h.s.guard = func(_ *pcIPv6Guard, on bool) error {
			calls = append(calls, on)
			if on && rejectGuard {
				return errors.New("denied")
			}
			return nil
		}
		err := h.s.sync(&dnsHookRules{globalPrefixes: []string{"8.0.0.0/8"}}, "utun4", time.Now())
		if err == nil || h.s.IPv6 != nil || len(calls) != 2 || !calls[0] || calls[1] || rejectGuard && len(h.ops) != 0 {
			t.Fatal(err, calls, h.ops)
		}
	}
}

func TestPCIPv6PlatformCommands(t *testing.T) {
	for _, platform := range []string{"darwin", "windows", "linux"} {
		g := new(pcIPv6Guard)
		var calls []string
		run := func(argv []string, input string) (string, error) {
			cmd := strings.Join(argv, " ")
			calls = append(calls, cmd+" "+input)
			switch cmd {
			case "pfctl -sr":
				return `anchor "com.apple/*" all`, nil
			case "pfctl -si":
				return "Status: Enabled", nil
			case "pfctl -E":
				return "Token : 123", nil
			}
			return "", nil
		}
		for _, on := range []bool{true, true, false} {
			if err := g.apply(platform, on, run); err != nil {
				t.Fatal(err)
			}
		}
		all := strings.Join(calls, "\n")
		for _, part := range map[string][]string{
			"darwin":  {"-X 123", "inet6 all", "-F rules"},
			"windows": {"-Action Block", "::/0", "Remove-NetFirewallRule"},
			"linux":   {"hook output", "hook input", "delete table ip6 mynet_pc_v6"},
		}[platform] {
			if !strings.Contains(all, part) {
				t.Fatal(platform, part)
			}
		}
		if strings.Count(all, "pfctl -E") > 1 || g.PFRef != "" {
			t.Fatal(platform)
		}
	}
}

func TestPCPFGuardDrift(t *testing.T) {
	const rule = "block drop quick on ! lo0 inet6 all"
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"No ALTQ support in kernel\nALTQ related functions disabled\n" + rule, true},
		{"", false}, {rule + "\npass all", false}, {"block drop quick inet6 all", false},
	} {
		if pfOnlyGuard(tc.text, rule) != tc.want {
			t.Fatal(tc.text)
		}
	}
}
