//go:build linux && !android

package mynet

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

func TestSmartGatewayLegacyMatrix(t *testing.T) {
	for _, region := range []string{"domestic", "international"} {
		for _, policy := range []string{"blacklist", "whitelist"} {
			t.Run(region+"-"+policy, func(t *testing.T) {
				src, mode, e := domain.ResolveProxySplit(region, policy)
				if e != nil {
					t.Fatal(e)
				}
				p := domain.ProxyPolicy{Enabled: true, Role: "client", Region: region, Policy: policy, Split: &domain.ProxySplit{ListSource: src, MatchMode: mode}, DomainRules: &domain.ProxyDomainRules{CustomDomains: []string{"one.test"}, CustomDirect: []string{"two.test"}, CustomIPs: []string{"192.0.2.1"}}, Exits: []domain.ProxyExit{{NodeID: "2", Order: 1, Weight: 10, Enabled: true}, {NodeID: "3", Order: 1, Weight: 80, Enabled: true}, {NodeID: "4", Weight: 90}}}
				st := &domain.ProxyIntentState{Local: &domain.StampedProxyPolicy{Policy: p}}
				original := sgHash(st)
				g, b := sgImport(st, nil, HostDNSEnv{})
				if !g.Enabled || g.DefaultPolicy != "smart" || g.DNS.Mode != "preserve" || b.Migration != "compatible" || sgHash(st) != original {
					t.Fatal(b)
				}
				exits := domain.RuntimeExits(st.Effective().Policy.Exits, false)
				if len(exits) != 2 || exits[0].NodeID != "3" || exits[1].Weight != 10 {
					t.Fatal(exits)
				}
				for _, op := range []string{"startup", "restore", "reconcile"} {
					c := sgContext{base: b, state: sgJournal{Version: 1, Active: g}}
					ex := &sgTestExecutor{}
					if _, err := c.execute(ex, op, sgRequest{}); err != nil || ex.live || sgHash(st) != original {
						t.Fatal(op, err)
					}
				}
				st.Local.Policy.Exits[0].Weight++
				_, next := sgImport(st, nil, HostDNSEnv{})
				if next.Digest == b.Digest {
					t.Fatal("weight change did not invalidate plan")
				}
			})
		}
	}
	for _, kind := range []string{"full", "tunnel", "peer", "redirect", "unified", "clean", "direct", "listen", "acl", "table", "old-cloud", "off", "defaults", "bad"} {
		t.Run(kind, func(t *testing.T) {
			st := &domain.ProxyIntentState{Local: &domain.StampedProxyPolicy{Policy: domain.ProxyPolicy{Enabled: true, Role: "client"}}}
			p := &st.Local.Policy
			d := &domain.GatewayDNSConfig{}
			want := "legacy"
			switch kind {
			case "full":
				p.FullTunnel = true
			case "tunnel":
				p.DoHMode = "tunnel"
			case "peer":
				p.DNS = &domain.ProxyDNS{Mode: "peer", PeerServers: []domain.DNSServer{{Addr: "192.0.2.1"}}}
			case "redirect":
				p.DNS = &domain.ProxyDNS{RedirectTarget: "192.0.2.2"}
			case "unified":
				d.UpstreamMode = "all"
				d.UnifiedUpstreams = []string{"127.0.0.1:6553"}
			case "clean":
				d.CleanUpstreams = []string{"192.0.2.1"}
			case "direct":
				d.DirectUpstreams = []string{"192.0.2.1"}
			case "listen":
				d.ListenAddr = "127.0.0.1:5400"
			case "table":
				p.Table = 333
			case "acl":
				st.SourceACL = &domain.SourceACL{Enabled: true, LAN: []string{"lan0"}, Rules: []domain.SourceRule{{Action: "deny", Groups: []domain.SourceGroup{{Addresses: []string{"192.168.1.1"}}}}, {Action: "proxy", Groups: []domain.SourceGroup{{Addresses: []string{"192.168.1.0/24"}}}}, {Action: "direct", All: true}}}
				if e := st.SourceACL.Validate(); e != nil {
					t.Fatal(e)
				}
			case "off":
				p.Enabled = false
				want = "compatible"
			case "old-cloud":
				st.Cloud, st.Local = st.Local, nil
				want = "compatible"
			case "defaults":
				p.DNS = &domain.ProxyDNS{Gateway: &domain.GatewayDNSConfig{}}
				*d = sgNormalizedDNS(*d)
				want = "compatible"
			case "bad":
				d.Mode = "invalid"
				want = "blocked"
			}
			before := sgHash([]any{st, d})
			g, b := sgImport(st, d, HostDNSEnv{})
			if b.Migration != want || g.Enabled == (kind == "off") || before != sgHash([]any{st, d}) {
				t.Fatal(b)
			}
			c := sgContext{base: b, state: sgJournal{Version: 1, Active: g}}
			if want != "compatible" && c.preflight(g) == nil {
				t.Fatal("legacy takeover allowed")
			}
			ex := &sgTestExecutor{failRestore: true}
			if _, e := c.execute(ex, "startup", sgRequest{}); e != nil || ex.live {
				t.Fatal("startup replaced baseline", e)
			}
		})
	}
}
func TestSmartGatewayProjectionRecovery(t *testing.T) {
	for _, phase := range []string{"before", "after", "external"} {
		t.Run(phase, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "proxy.conf")
			prev := &sgProjection{Absent: true, Applied: sgHash("candidate")}
			c := sgContext{dir: dir, state: sgJournal{Version: 1, Projection: prev, Trial: &sgTrial{Phase: "recovering"}}}
			if e := c.save(); e != nil {
				t.Fatal(e)
			}
			if phase == "after" || phase == "external" {
				data := "candidate"
				if phase == "external" {
					data = "unrelated"
				}
				if e := os.WriteFile(path, []byte(data), 0600); e != nil {
					t.Fatal(e)
				}
			}
			raw, e := os.ReadFile(filepath.Join(dir, "gateway-intent-v1.json"))
			if e != nil {
				t.Fatal(e)
			}
			c.state = sgJournal{}
			if e = json.Unmarshal(raw, &c.state); e != nil {
				t.Fatal(e)
			}
			e = c.projection(dir, false, true)
			data, readErr := os.ReadFile(path)
			if phase == "external" {
				if e == nil || string(data) != "unrelated" || c.state.Projection == nil {
					t.Fatal("external write lost")
				}
				return
			}
			if e != nil || !os.IsNotExist(readErr) || c.state.Projection != nil {
				t.Fatal(e, readErr)
			}
			if e = c.projection(dir, false, true); e != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestSmartGatewayOldDriver(t *testing.T) {
	path := filepath.Join(t.TempDir(), "driver")
	for i, data := range []string{"proxy.conf loaded", "gateway-pins-v1", "gateway-pins-v1 gateway.pins.ack"} {
		if e := os.WriteFile(path, []byte(data), 0600); e != nil {
			t.Fatal(e)
		}
		if sgPinDriver(path) != (i == 2) {
			t.Fatal(i)
		}
	}
}

func TestSmartGatewayPluginOnly(t *testing.T) {
	cfg := domain.NewPluginProxy()
	b := sgBaseline{Migration: "fresh"}
	if sgPluginBaseline(b, &cfg, false).Migration != "fresh" {
		t.Fatal("installer defaults treated as legacy")
	}
	pp, e := domain.DecodePluginProxy(&cfg)
	if e != nil {
		t.Fatal(e)
	}
	pp.MaxExits = 1
	pp.Exits = []domain.ProxyExit{{NodeID: "3", Weight: 5, Enabled: true}, {NodeID: "2", Weight: 20, Enabled: true}}
	cfg.Config, _ = domain.EncodePluginProxyBody(pp)
	first := sgPluginBaseline(b, &cfg, false)
	if first.Migration != "compatible" || len(pp.EffectiveExits()) != 1 || pp.EffectiveExits()[0].NodeID != "2" {
		t.Fatal(first)
	}
	pp.MaxExits = 2
	cfg.Config, _ = domain.EncodePluginProxyBody(pp)
	if sgPluginBaseline(b, &cfg, false).Digest == first.Digest {
		t.Fatal("stale plan accepted")
	}
	pp.Groups = []domain.ProxyGroup{{Name: "private", Targets: []string{"192.0.2.0/24"}}}
	cfg.Config, _ = domain.EncodePluginProxyBody(pp)
	if sgPluginBaseline(b, &cfg, false).Migration != "legacy" {
		t.Fatal("group would be replaced")
	}
	cfg.Config = []byte("{")
	if sgPluginBaseline(b, &cfg, false).Migration != "blocked" {
		t.Fatal("corrupt plugin")
	}
}

func TestSmartGatewayReadOnlyUpgrade(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	t.Setenv("MYNET_CONFIG_HOME", home)
	st := &domain.ProxyIntentState{Local: &domain.StampedProxyPolicy{Policy: domain.ProxyPolicy{Enabled: true, Role: "client"}}}
	st.Status.LastError = "lua executor"
	if err := SaveProxyState(st); err != nil {
		t.Fatal(err)
	}
	if err := SaveGatewayDNSConfig(domain.GatewayDNSConfig{UpstreamMode: "all", UnifiedUpstreams: []string{"192.0.2.1"}}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(ProxyStateDir(), "proxy_intent.json"), gatewayDNSConfigPath()} {
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("unsafe permissions")
		}
		c := sgContext{}
		c.loadBaseline()
		if c.base.Migration != "legacy" || !c.state.Active.Enabled {
			t.Fatal(c.base)
		}
		after, err := os.ReadFile(path)
		if err != nil || string(after) != string(before) {
			t.Fatal("discovery wrote legacy config")
		}
	}
}
func TestSmartGatewayCrashRecovery(t *testing.T) {
	if dir := os.Getenv("SG_TEST_CHILD_DIR"); dir != "" {
		c := sgContext{dir: dir, state: sgJournal{Version: 1, Trial: &sgTrial{Phase: "applying", LegacyBaseline: true}}, auth: map[string]bool{"2": true}, exits: []domain.ProxyExit{{NodeID: "2", Enabled: true}}}
		if err := c.projection(dir, true, true); err != nil {
			t.Fatal(err)
		}
		syscall.Kill(os.Getpid(), syscall.SIGKILL)
		t.Fatal("missing kill")
	}
	dir := t.TempDir()
	t.Setenv("MYNET_HOME", dir)
	t.Setenv("MYNET_CONFIG_HOME", dir)
	path := filepath.Join(dir, "proxy.conf")
	off := RenderGnbProxyConf(nil)
	if e := os.WriteFile(path, []byte(off), 0600); e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSmartGatewayCrashRecovery$")
	cmd.Env = append(os.Environ(), "SG_TEST_CHILD_DIR="+dir)
	output, e := cmd.CombinedOutput()
	if e == nil || cmd.ProcessState == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("child %v %s", e, output)
	}
	c := sgContext{dir: dir}
	data, e := os.ReadFile(filepath.Join(dir, "gateway-intent-v1.json"))
	if e != nil || json.Unmarshal(data, &c.state) != nil || c.state.Projection == nil || c.state.Trial == nil || c.state.Trial.Phase != "applying" {
		t.Fatal("journal not durable")
	}
	data, e = os.ReadFile(path)
	if e != nil || sgHash(string(data)) != c.state.Projection.Applied || string(data) == off {
		t.Fatal("missing candidate")
	}
	if e = c.projection(dir, false, true); e != nil {
		t.Fatal(e)
	}
	data, e = os.ReadFile(path)
	if e != nil || string(data) != off {
		t.Fatal("driver baseline lost")
	}
}

func TestSmartGatewayInterruptedLuaUpgrade(t *testing.T) {
	for _, root := range []string{"default", "custom"} {
		t.Run(root, func(t *testing.T) { testInterruptedLuaUpgrade(t, root) })
	}
}
func testInterruptedLuaUpgrade(t *testing.T, root string) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	t.Setenv("MYNET_CONFIG_HOME", "")
	if root == "custom" {
		t.Setenv("MYNET_CONFIG_HOME", filepath.Join(home, "alternate"))
	}
	t.Setenv("MYNET_RUN_ROOT", filepath.Join(home, "run"))
	for _, body := range []string{"", "PROXY_ENABLED=2", "PROXY_ENABLED=1\nPROXY_ENABLED=0", "PROXY_ENABLED=\"1"} {
		writeLegacyProxyConf(t, home, body)
		c := sgContext{}
		c.loadBaseline()
		if c.base.Migration != "blocked" {
			t.Fatal("malformed source accepted", c.base)
		}
		if _, e := MigrateLegacyProxyConf(home, false); e == nil {
			t.Fatal("malformed migration accepted")
		}
	}
	body := "PROXY_ENABLED=1\nPROXY_MODE=client\nNODE_REGION=non_domestic\nPROXY_PEERS=3,2\n"
	writeLegacyProxyConf(t, home, body)
	c := sgContext{}
	c.loadBaseline()
	if c.base.Migration != "legacy" || !c.state.Active.Enabled {
		t.Fatal(c.base)
	}
	if res, e := MigrateLegacyProxyConf(home, false); e != nil || !res.Migrated {
		t.Fatal(res, e)
	}
	c.loadBaseline()
	if c.base.Migration != "compatible" || !c.state.Active.Enabled {
		t.Fatal(c.base)
	}
	st := loadLocalIntent(t, home)
	if st.Local.Policy.Policy != "blacklist" || len(st.Local.Policy.Exits) != 2 || st.Local.Policy.Exits[0].NodeID != "3" {
		t.Fatal("legacy order changed")
	}
	raw, e := os.ReadFile(legacyProxyConfPath(home))
	if e != nil || string(raw) != body {
		t.Fatal("legacy file changed")
	}
}

func TestSmartGatewayRevokedServerRecovery(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MYNET_HOME", dir)
	t.Setenv("MYNET_CONFIG_HOME", dir)
	before := RenderGnbProxyConf(&domain.PluginProxyConfig{Role: "server"})
	c := sgContext{dir: dir, state: sgJournal{Version: 1, Projection: &sgProjection{Before: before, Applied: sgHash("candidate")}}}
	path := filepath.Join(dir, "proxy.conf")
	if e := os.WriteFile(path, []byte("candidate"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := c.projection(dir, false, true); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(path)
	if e != nil || string(raw) != RenderGnbProxyConf(nil) {
		t.Fatal("revoked server permission restored")
	}
}
