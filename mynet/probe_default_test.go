package mynet

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/driver"
	"github.com/mynet-club/mynet_agent/shared/config"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/tunnelstate"
)

func TestProbeDefaultPlatforms(t *testing.T) {
	for _, platform := range []string{"windows", "darwin", "linux", "freebsd", "android", "ios", "openwrt"} {
		want := platform == "windows" || platform == "darwin" || platform == "linux"
		if defaultProbePlatform(platform, false) != want || defaultProbePlatform(platform, true) {
			t.Errorf("wrong default on %s", platform)
		}
	}
}

func probeFixture(t *testing.T, online bool) (*driver.GNBDriver, string) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("MYNET_HOME", root)
	t.Setenv("MYNET_CONFIG_HOME", "")
	t.Setenv("MYNET_DATA_HOME", "")
	t.Setenv("MYNET_PROBE_POLICY", "")
	store := &config.Store{}
	m := &domain.ModeFile{Mode: domain.ModeLocal, Active: domain.ActiveTarget{NodeID: "42", Driver: domain.DriverTypeGNB}}
	if online {
		m.Mode = domain.ModeOnline
		m.Active.TenantID = "t_9"
	}
	if err := store.SaveMode(m); err != nil {
		t.Fatal(err)
	}
	src, _, err := store.ReadActiveSource()
	if err != nil {
		t.Fatal(err)
	}
	d := driver.NewGNBDriver(42)
	d.Binary = "fixture-gnb"
	d.Exec = func(name string, args ...string) ([]byte, error) {
		switch {
		case name == "systemctl" && args[0] == "show":
			return []byte("loaded"), nil
		case name == "systemctl" && args[0] == "is-active":
			return []byte("active"), nil
		case name == d.Binary && len(args) == 1 && args[0] == "--version":
			return []byte("GNB version 1.7.0-beta-rc.1  protocol version 1.7.0\r\nFeatures: probe-v1 probe-v2\r\n"), nil
		default:
			t.Fatalf("unexpected command %s %v", name, args)
			return nil, nil
		}
	}
	return d, filepath.Join(src, "plugins")
}

// Minimal map with zero peer slots, so the fixture is independent of the
// platform-specific node layout.
func writeProbeMap(t *testing.T, dir string, node uint64, now time.Time) {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 2168)
	put := func(off int, value uint64) { binary.NativeEndian.PutUint64(raw[off:], value) }
	copy(raw, "GNB")
	for i, off := range []int{2048, 2072, 2088, 2128, 2144} {
		put(16+8*i, uint64(off))
		put(off, []uint64{16, 8, 32, 8, 16}[i])
	}
	copy(raw[2056:], "GNB MAP File")
	put(2104, node)
	put(2136, uint64(now.Unix()))
	copy(raw[2152:], "NODE")
	if err := os.WriteFile(filepath.Join(dir, "gnb.map"), raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestProbeDefaultLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name   string
		live   bool
		online bool
	}{{"first-start", false, false}, {"online-upgrade", true, true}, {"local-upgrade", true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			d, base := probeFixture(t, tc.online)
			if err := tunnelstate.MarkWant(tc.live, "gnb"); err != nil {
				t.Fatal(err)
			}
			if builtForOpenWrt || !defaultProbePlatform(runtime.GOOS, openWrtPrefix() != "") {
				d.Exec = func(string, ...string) ([]byte, error) { t.Fatal("driver invoked"); return nil, nil }
				if marker, err := prepareProbeDefault(d, tc.live); marker != "" || err != nil || ProbeMigrationNeeded() {
					t.Fatal("unsupported platform", marker, err)
				}
				return
			}
			if ProbeMigrationNeeded() != tc.live {
				t.Fatal("unexpected migration eligibility")
			}
			if _, err := os.Stat(base); !os.IsNotExist(err) {
				t.Fatal("startup check wrote plugin directory")
			}
			if err := os.MkdirAll(d.ConfDir, 0700); err != nil {
				t.Fatal(err)
			}
			if tc.live {
				writeProbeMap(t, d.ConfDir, 42, time.Now())
			}
			policy := filepath.Join(d.ConfDir, "probe.policy")
			if err := os.WriteFile(policy, []byte("stale"), 0600); err != nil {
				t.Fatal(err)
			}
			marker, err := prepareProbeDefault(d, tc.live)
			if err != nil || marker != filepath.Join(d.ConfDir, "probe.enabled") {
				t.Fatal("default missing", marker, err)
			}
			if raw, err := os.ReadFile(marker); err != nil || string(raw) != "probe-v1+native\n" {
				t.Fatalf("marker %q: %v", raw, err)
			}
			if pc, err := (&config.Store{}).LoadPlugin(base, "probe"); err != nil || !pc.Enabled {
				t.Fatal("plugin not enabled", err)
			}
			if _, err := os.Stat(policy); !os.IsNotExist(err) {
				t.Fatal("stale lease retained")
			}
			if err := os.WriteFile(policy, []byte("current"), 0600); err != nil {
				t.Fatal(err)
			}
			if tc.live {
				// Simulate interruption after persisting the marker but before reload.
				if path, err := prepareProbeDefault(d, true); err != nil || path != marker || !ProbeMigrationNeeded() {
					t.Fatal("interrupted reload not retried", path, err)
				}
			}
			finishProbeDefault(marker)
			d.Exec = func(string, ...string) ([]byte, error) { t.Fatal("repeated command"); return nil, nil }
			if path, err := prepareProbeDefault(d, tc.live); path != "" || err != nil || ProbeMigrationNeeded() {
				t.Fatal("repeated activation", path, err)
			}
			if raw, err := os.ReadFile(policy); err != nil || string(raw) != "current" {
				t.Fatal("live lease modified", err)
			}
			if err := setProbeEnabled(false); err != nil {
				t.Fatal(err)
			}
			if path, err := prepareProbeDefault(d, false); path != "" || err != nil || ProbeMigrationNeeded() {
				t.Fatal("explicit disable lost", path, err)
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatal("disabled marker retained")
			}
		})
	}
}

func TestProbeDefaultGuards(t *testing.T) {
	if builtForOpenWrt || !defaultProbePlatform(runtime.GOOS, openWrtPrefix() != "") {
		t.Skip("no default on this platform")
	}
	for _, tc := range []string{"stopped", "not-alive", "stale-map", "wrong-map", "wrong-driver", "wrong-node", "policy", "restricted", "malformed", "old-gnb"} {
		t.Run(tc, func(t *testing.T) {
			d, base := probeFixture(t, true)
			state := tunnelstate.State{WantRunning: true, Driver: "gnb", NodeID: "42"}
			marker := filepath.Join(d.ConfDir, "probe.enabled")
			d.Exec = func(string, ...string) ([]byte, error) { t.Fatal("driver invoked"); return nil, nil }
			switch tc {
			case "stopped":
				state.WantRunning = false
			case "stale-map":
				writeProbeMap(t, d.ConfDir, 42, time.Now().Add(-time.Minute))
			case "wrong-map":
				writeProbeMap(t, d.ConfDir, 43, time.Now())
			case "not-alive":
				writeProbeMap(t, d.ConfDir, 42, time.Now())
				d.Exec = func(name string, args ...string) ([]byte, error) {
					if name != "systemctl" {
						t.Fatal("checked capabilities on stopped driver")
					}
					if args[0] == "show" {
						return []byte("loaded"), nil
					}
					return []byte("inactive"), nil
				}
			case "wrong-driver":
				state.Driver = "wireguard"
			case "wrong-node":
				state.NodeID = "43"
			case "policy":
				t.Setenv("MYNET_PROBE_POLICY", filepath.Join(d.ConfDir, "custom.policy"))
			case "restricted":
				if err := os.MkdirAll(d.ConfDir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(marker, []byte("probe-v1\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "malformed":
				if err := os.MkdirAll(base, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(base, "probe.json"), []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			case "old-gnb":
				d.Exec = func(string, ...string) ([]byte, error) { return []byte("Features: proxy"), nil }
			}
			if err := tunnelstate.Save(state); err != nil {
				t.Fatal(err)
			}
			path, err := prepareProbeDefault(d, tc != "old-gnb")
			if path != "" || (err != nil) != (tc == "malformed" || tc == "old-gnb") {
				t.Fatalf("guard failed: %q %v", path, err)
			}
			raw, err := os.ReadFile(marker)
			if tc == "restricted" {
				if err != nil || string(raw) != "probe-v1\n" {
					t.Fatal("restricted marker overwritten")
				}
			} else if !os.IsNotExist(err) {
				t.Fatal("unexpected marker", err)
			}
		})
	}
}

func TestProbeDefaultPluginInstall(t *testing.T) {
	_, base := probeFixture(t, false)
	for _, want := range []bool{probeDefaultEnabled(), false} {
		if rc := pluginInstall([]string{"probe"}); rc != 0 {
			t.Fatal("install", rc)
		}
		if pc, err := (&config.Store{}).LoadPlugin(base, "probe"); err != nil || pc.Enabled != want {
			t.Fatal("probe preference", want, err)
		}
		if err := setProbeEnabled(false); err != nil {
			t.Fatal(err)
		}
	}
}

func TestProbeDefaultLegacyLocalIntent(t *testing.T) {
	d, _ := probeFixture(t, false)
	store := &config.Store{}
	li := domain.NewLocalIntent(domain.DriverTypeGNB, "42", "10.0.0.1/32")
	if err := store.SaveLocalIntent(&li); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UseLocal(); err != nil {
		t.Fatal(err)
	}
	lifecycle, err := buildLifecycleDriver(domain.DriverTypeGNB)
	if err != nil {
		t.Fatal(err)
	}
	g := lifecycle.(*driver.GNBDriver)
	if g.ConfDir != d.ConfDir {
		t.Fatalf("driver path %q, want %q", g.ConfDir, d.ConfDir)
	}
	if !probeDefaultEnabled() {
		return
	}
	g.Exec, g.Binary = d.Exec, d.Binary
	marker, err := prepareProbeDefault(g, false)
	if err != nil || marker != filepath.Join(g.ConfDir, "probe.enabled") {
		t.Fatal(marker, err)
	}
	if err := setProbeEnabled(false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("legacy opt-out did not remove marker")
	}
}
