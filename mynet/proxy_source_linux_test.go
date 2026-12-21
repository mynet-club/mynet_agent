//go:build linux

package mynet

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/shared"
	"github.com/mynet-club/mynet_agent/shared/domain"
)

// Run the compiled test binary under unshare -n. Never touch the host firewall.
func TestSourceNetworkNamespace(t *testing.T) {
	if os.Getenv("MYNET_ACL_NETNS") != "1" {
		t.Skip("requires isolated root network namespace")
	}
	a, _ := os.Readlink("/proc/self/ns/net")
	b, _ := os.Readlink("/proc/1/ns/net")
	if a == "" || b == "" || a == b {
		t.Fatal("not isolated")
	}
	run := func(cmd string) string {
		t.Helper()
		v := strings.Fields(cmd)
		out, err := exec.Command(v[0], v[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v %s", cmd, err, out)
		}
		return string(out)
	}
	if v := run("ip -o link"); strings.Count(v, "\n") != 1 {
		t.Fatal("namespace not empty")
	}
	s, p, rt := sourceFixture(t)
	home := os.Getenv("MYNET_HOME")
	for _, dev := range []string{"tun0", "wan0"} {
		run("ip link add " + dev + " type dummy")
		run("ip link set " + dev + " up")
	}
	run("ip route add default dev wan0") // GUARD-OK isolated netns test fixture, never a host route
	run("ip link add lan0 type veth peer name client")
	run("ip addr add 192.0.2.1/24 dev lan0")
	run("ip link set lan0 up")
	for _, dev := range []string{"wan0", "nonexistent"} {
		if checkSourceIngress(&domain.SourceACL{Enabled: true, LAN: []string{dev}}) == nil {
			t.Fatal("invalid LAN", dev)
		}
	}
	peer := exec.Command("unshare", "-n", "sleep", "120")
	if err := peer.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { peer.Process.Kill(); peer.Wait() }()
	pid := fmt.Sprint(peer.Process.Pid)
	for i := 0; i < 1000; i++ {
		if v, _ := os.Readlink("/proc/" + pid + "/ns/net"); v != "" && v != a {
			break
		}
		time.Sleep(time.Millisecond)
	}
	run("ip link set client netns " + pid)
	ns := "nsenter -t " + pid + " -n "
	run(ns + "ip link set client address 02:00:00:00:00:02")
	run(ns + "ip link set client up")
	for i := 2; i <= 6; i++ {
		run(ns + fmt.Sprintf("ip addr add 192.0.2.%d/24 dev client", i))
	}
	run(ns + "ip route add default via 192.0.2.1") // GUARD-OK isolated netns test fixture, never a host route
	run("sysctl -w net.ipv4.ip_forward=1")
	run("nft add table ip unrelated")
	run("nft add chain ip unrelated out { type filter hook forward priority 5 ; }")
	for _, dev := range []string{"tun0", "wan0"} {
		run("nft add rule ip unrelated out oifname " + dev + " counter")
	}
	rt.IPSetFile = filepath.Join(home, "targets")
	if err := os.WriteFile(rt.IPSetFile, []byte("198.51.100.0/24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := SaveDynamicIPSetFile(DynamicIPSetFilePath(""), []string{"198.51.100.7", "198.18.0.1", "198.18.0.1"}); err != nil {
		t.Fatal(err)
	}
	st := &domain.ProxyIntentState{Local: &domain.StampedProxyPolicy{Policy: *p}, SourceACL: rt.SourceACL}
	if err := SaveProxyState(st); err != nil {
		t.Fatal(err)
	}
	plan := &ApplyPlan{ProxyOnly: true, Proxy: planProxy(p, rt)}
	apply := func() {
		t.Helper()
		if executeApply(s, plan, false) != 0 {
			t.Fatal("apply failed")
		}
	}
	apply()
	apply()
	if v := run("ip rule show"); strings.Count(v, "fwmark") != 1 {
		t.Fatal(v)
	}
	if v := run("ip route show default"); !strings.Contains(v, "wan0") {
		t.Fatal(v)
	}
	if !strings.Contains(run("ip route show table 200"), "tun0") {
		t.Fatal("missing route")
	}
	check := func(src int, dst, want string) {
		t.Helper()
		before := run("nft list chain ip unrelated out")
		py := fmt.Sprintf("import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('192.0.2.%d',0)); s.sendto(b'acl',('%s',12345))", src, dst)
		if out, err := exec.Command("nsenter", "-t", pid, "-n", "python3", "-c", py).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		after := run("nft list chain ip unrelated out")
		for _, dev := range []string{"tun0", "wan0"} {
			line := func(x string) string {
				for _, l := range strings.Split(x, "\n") {
					if strings.Contains(l, dev) {
						return l
					}
				}
				return ""
			}
			if (line(before) != line(after)) != (dev == want) {
				t.Fatalf("src %d dst %s want %s before %s after %s", src, dst, want, before, after)
			}
		}
	}
	check(6, "198.18.0.1", "tun0")
	check(2, "203.0.113.1", "tun0")
	if err := applySourceBatch(home, "bad nft syntax\n", proxyAllCmds(s, p, rt), p, false); err == nil {
		t.Fatal("accepted bad refresh")
	}
	check(2, "203.0.113.1", "tun0")
	check(3, "198.51.100.2", "wan0")
	check(3, "203.0.113.1", "tun0")
	check(4, "198.51.100.2", "wan0")
	check(5, "198.51.100.2", "")
	check(6, "198.51.100.2", "tun0")
	check(6, "203.0.113.1", "wan0")
	run("ip link del tun0")
	check(2, "203.0.113.1", "")
	check(5, "203.0.113.1", "")
	run("ip link add tun0 type dummy")
	run("ip link set tun0 up")
	apply()
	check(2, "203.0.113.1", "tun0")
	if err := applySourceBatch(home, "", proxyAllCmds(s, p, rt), p, true); err != nil {
		t.Fatal(err)
	}
	check(6, "198.51.100.2", "tun0")
	if err := os.WriteFile(rt.IPSetFile, []byte("203.0.113.0/24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	apply()
	check(6, "198.51.100.2", "wan0")
	check(6, "203.0.113.1", "tun0")
	run("nft delete table ip mynet_proxy")
	script, err := firewallIncludeScript("tun0", "wan0")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(FirewallProxyNftPath(home)), "replay.sh")
	if err := os.WriteFile(path, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	run("sh " + path)
	check(6, "203.0.113.1", "tun0")
	if !strings.Contains(run("nft list table ip mynet_proxy"), "src_guard") {
		t.Fatal("replay")
	}
	rt.SourceACL.Enabled = false
	apply()
	if strings.Contains(run("nft list table ip mynet_proxy"), "src_") {
		t.Fatal("stale ACL")
	}
	run("ip route add 198.18.0.0/16 dev wan0 table 200") // GUARD-OK isolated netns test fixture, never a host route
	rt.ExitVia = "10.1.1.1"
	rt.SourceACL.Enabled = true
	apply()
	if err := retireSourceACL(s, false); err != nil {
		t.Fatal(err)
	}
	if err := retireSourceACL(s, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(run("nft list tables"), "mynet_proxy") || strings.Contains(run("ip rule show"), "fwmark") || sourceInstalled(home) {
		t.Fatal("stop left classifier")
	}
	run("nft list table ip unrelated")
	apply()
	plan.Proxy = nil
	apply()
	apply()
	if strings.Contains(run("nft list tables"), "mynet_proxy") || strings.Contains(run("ip rule show"), "fwmark") {
		t.Fatal("disable left classifier")
	}

	if v := run("ip route show table 200"); !strings.Contains(v, "198.18.") || strings.Contains(v, "tun0") {
		t.Fatal(v)
	}
	if !builtForOpenWrt {
		plan.Proxy = planProxy(p, rt)
		apply()
		if err := shared.WriteSnapshot(shared.DefaultSnapshotPath(), s); err != nil {
			t.Fatal(err)
		}
		if err := setRuntimeMode("pc"); err != nil {
			t.Fatal(err)
		}
		if sourceInstalled(home) || !isPCProxyForm(s) || strings.Contains(run("ip rule show"), "fwmark") || strings.Contains(run("nft list tables"), "mynet_proxy") {
			t.Fatal("GW -> PC")
		}
		if v := run("ip route show table 200"); !strings.Contains(v, "198.18.") {
			t.Fatal(v)
		}
		// The same Linux machine now uses a PC session. No gateway classifier
		// should reappear, and clearing the PC session restores the original FIB.
		prefixes, err := pcGlobalPrefixes([]string{"192.0.2.0/24", "203.0.113.7"})
		if err != nil {
			t.Fatal(err)
		}
		run("ip -6 addr add 2001:db8:12::1/64 dev lan0 nodad")
		run(ns + "ip -6 addr add 2001:db8:12::2/64 dev client nodad")
		checkV6 := func(block bool) {
			t.Helper()
			out, err := exec.Command("python3", "-c", "import socket; socket.socket(socket.AF_INET6,socket.SOCK_DGRAM).sendto(b'test',('2001:db8:12::2',23456))").CombinedOutput()
			if (err != nil) != block || (block && !strings.Contains(string(out), "PermissionError")) {
				t.Fatalf("IPv6 block=%v %v %s", block, err, out)
			}
		}
		checkV6(false)
		session := newPCProxySession()
		rules := &dnsHookRules{globalPrefixes: prefixes}
		for i := 0; i < 2; i++ {
			if err := session.sync(rules, "tun0", time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		checkV6(true)
		run("nft delete table ip6 mynet_pc_v6")
		if err := session.sync(rules, "tun0", time.Now()); err != nil {
			t.Fatal(err)
		}
		checkV6(true)
		for ip, dev := range map[string]string{"192.0.2.5": "lan0", "10.1.2.3": "wan0", "203.0.113.7": "wan0", "203.0.113.8": "tun0", "8.8.8.8": "tun0"} {
			if out := run("ip route get " + ip); !strings.Contains(out, "dev "+dev) {
				t.Fatal(out)
			}
		}
		session = newPCProxySession()
		if err := session.load("tun0"); err != nil {
			t.Fatal(err)
		}
		if err := session.release(time.Now()); err != nil {
			t.Fatal(err)
		}
		checkV6(false)
		if v := run("ip route show table main"); strings.Contains(v, "tun0") || !strings.Contains(v, "default dev wan0") {
			t.Fatal(v)
		}
	}
}
