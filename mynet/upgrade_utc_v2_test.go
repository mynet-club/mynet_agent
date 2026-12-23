package mynet

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/upgrade"
)

func TestUpgradeUTCHealthyEdgeWithoutEnvFailsClosedAndProbesRealSources(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test runs on unix")
	}
	home := t.TempDir()
	t.Setenv("MYNET_UTC_EDGE_SOCK", "")
	t.Setenv("MYNET_UTC_RELAY_CONFIG", "")
	t.Setenv("MYNET_LOCAL_API", "127.0.0.1:1")

	// 1. Without env, socket, localapi, or edge.conf, utc-edge must NOT silently succeed.
	if err := UpgradeUTCHealthy(home, "utc-edge"); err == nil {
		t.Fatal("expected utc-edge check to fail when no env, socket, localapi, or listen_endpoint exists")
	}

	// 2. With edge.conf pointing to an active local TCP listener, utc-edge check succeeds.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	cfgDir := filepath.Join(home, "conf", "utc")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "edge.conf"), []byte(fmt.Sprintf("role = data\nlisten_endpoint = 127.0.0.1:%d\n", port)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := UpgradeUTCHealthy(home, "utc-edge"); err != nil {
		t.Fatalf("expected utc-edge check via edge.conf listener to pass, got %v", err)
	}

	// 3. When listener stops, utc-edge check fails.
	_ = ln.Close()
	if err := UpgradeUTCHealthy(home, "utc-edge"); err == nil {
		t.Fatal("expected utc-edge check to fail after listener closed")
	}

	// 4. With mynetd LocalAPI reporting enabled=true, running=false -> fails; running=true + active listener -> passes.
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	port2 := ln2.Addr().(*net.TCPAddr).Port

	relayRunning := false
	relayErr := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/utc/relay/status" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"data": map[string]any{
				"enabled":     true,
				"running":     relayRunning,
				"listen_port": port2,
				"last_error":  relayErr,
			},
		})
	}))
	defer srv.Close()
	t.Setenv("MYNET_LOCAL_API", strings.TrimPrefix(srv.URL, "http://"))

	if err := UpgradeUTCHealthy(home, "utc-edge"); err == nil {
		t.Fatal("expected utc-edge check to fail when localapi reports running=false")
	}
	relayRunning = true
	relayErr = "bind failed"
	if err := UpgradeUTCHealthy(home, "utc-edge"); err == nil {
		t.Fatal("expected utc-edge check to fail when localapi reports last_error")
	}
	relayErr = ""
	if err := UpgradeUTCHealthy(home, "utc-edge"); err != nil {
		t.Fatalf("expected utc-edge check via localapi to pass, got %v", err)
	}
}

func startFakeUTCDControlSocket(t *testing.T, sockPath string) func() {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				req := make([]byte, 16)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				payload := []byte("status=running\n")
				rep := make([]byte, 16)
				binary.BigEndian.PutUint32(rep[0:4], 0x4d4e4354)
				binary.BigEndian.PutUint16(rep[4:6], 1)
				binary.BigEndian.PutUint16(rep[6:8], 0x1100)
				binary.BigEndian.PutUint32(rep[8:12], binary.BigEndian.Uint32(req[8:12]))
				binary.BigEndian.PutUint32(rep[12:16], uint32(len(payload)))
				_, _ = c.Write(rep)
				_, _ = c.Write(payload)
			}(conn)
		}
	}()
	return func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}
}

func buildSignedUTCTestPkg(t *testing.T, priv string, target upgrade.PackageTargetV2, pkg, ver, build string, files map[string]string) string {
	t.Helper()
	payloadDir := t.TempDir()
	for rel, content := range files {
		full := filepath.Join(payloadDir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	spec := upgrade.PackageBuildSpecV2{
		Package:   pkg,
		Version:   ver,
		BuildID:   build,
		GitCommit: strings.Repeat("a", 40),
		Target:    target,
		Provides:  map[string]upgrade.ProvidedInterfaceV2{},
		Requires:  map[string]map[string]any{},
		Install: upgrade.InstallDirectiveV2{
			MinUpdaterVersion: "1.0.0",
			Restart:           []string{},
		},
	}
	if pkg == "utc-client" {
		spec.Install.Restart = []string{"utcd", "utc-edge"}
	}
	out := filepath.Join(t.TempDir(), pkg+"-"+build+".tgz")
	if _, err := upgrade.BuildSignedPackageV2(payloadDir, out, spec, priv); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := upgrade.SignFileBytes(priv, raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out+".sig", []byte(sig), 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestUpgradeExecutorRealUTCStateRestoreMatrix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test runs on unix")
	}

	cases := []struct {
		name         string
		utcdBefore   bool
		edgeBefore   bool
		failEdge     bool
		wantRollback bool
	}{
		{name: "both_stopped", utcdBefore: false, edgeBefore: false},
		{name: "only_utcd_ok", utcdBefore: true, edgeBefore: false},
		{name: "both_running_ok", utcdBefore: true, edgeBefore: true},
		{name: "both_running_edge_fail_rollback", utcdBefore: true, edgeBefore: true, failEdge: true, wantRollback: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			// Keep the Unix socket path below macOS's sun_path limit.
			home, err := os.MkdirTemp("", "utc-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(home) })
			t.Setenv("MYNET_UTC_EDGE_SOCK", "")
			t.Setenv("MYNET_UTC_CONTROL_SOCK", "")
			t.Setenv("MYNET_UTC_RELAY_CONFIG", "")
			t.Setenv("MYNET_LOCAL_API", "127.0.0.1:1")

			if tc.utcdBefore {
				stopUTCD := startFakeUTCDControlSocket(t, filepath.Join(home, "var", "utc", "control.sock"))
				defer stopUTCD()
			}

			var edgeListener net.Listener
			if tc.edgeBefore {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				edgeListener = ln
				defer ln.Close()
				port := ln.Addr().(*net.TCPAddr).Port
				cfgDir := filepath.Join(home, "conf", "utc")
				if err := os.MkdirAll(cfgDir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(cfgDir, "edge.conf"), []byte(fmt.Sprintf("role = data\nlisten_endpoint = 127.0.0.1:%d\n", port)), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			pub, priv, _, err := upgrade.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			target := upgrade.HostTargetV2()

			baseFiles := []string{
				buildSignedUTCTestPkg(t, priv, target, "mynet-agent", "0.5.0-rc.14", "agent-1", map[string]string{"bin/mynet": "#!/bin/sh\nexit 0\n", "bin/mynetd": "#!/bin/sh\nexit 0\n"}),
				buildSignedUTCTestPkg(t, priv, target, "gnb", "1.6.9-rc.14", "gnb-1", map[string]string{"bin/gnb": "#!/bin/sh\nexit 0\n", "bin/gnb_ctl": "#!/bin/sh\nexit 0\n", "bin/gnb_es": "#!/bin/sh\nexit 0\n", "bin/gnb_crypto": "#!/bin/sh\nexit 0\n"}),
				buildSignedUTCTestPkg(t, priv, target, "mynet-updater", upgrade.UpdaterVersionV2, "upd-1", map[string]string{"bin/mynet-updater": "#!/bin/sh\nexit 0\n"}),
				buildSignedUTCTestPkg(t, priv, target, "utc-client", "0.2.0", "utc-1", map[string]string{"bin/utcd": "#!/bin/sh\nexit 0\n", "bin/utc-edge": "#!/bin/sh\nexit 0\n"}),
			}

			active := map[string]bool{
				"mynetd":    false,
				"mynet_gnb": false,
				"utcd":      tc.utcdBefore,
				"utc-edge":  tc.edgeBefore,
			}
			var started []string
			upgrading := false
			edgeStartCount := 0
			rt := upgrade.NewRuntimeV2WithOptions(upgrade.RuntimeOptionsV2{
				Root:          root,
				ManagedRoot:   root,
				AllowNonLinux: true,
				SkipExecProbe: true,
				UTCTimeout:    500 * time.Millisecond,
				PollInterval:  50 * time.Millisecond,
				CheckUTC:      func(unit string) error { return UpgradeUTCHealthy(home, unit) },
				Control: func(action, unit string) error {
					switch action {
					case "is-active":
						if active[unit] {
							return nil
						}
						return upgrade.ErrUnitInactiveV2
					case "stop":
						active[unit] = false
						return nil
					case "start":
						active[unit] = true
						started = append(started, unit)
						if upgrading && unit == "utc-edge" {
							edgeStartCount++
							if tc.failEdge && edgeStartCount == 1 && edgeListener != nil {
								_ = edgeListener.Close()
							} else if tc.failEdge && edgeStartCount > 1 {
								port := resolveUTCEdgeListenPort(home)
								if ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
									edgeListener = ln
									t.Cleanup(func() { _ = ln.Close() })
								}
							}
						}
						return nil
					default:
						return nil
					}
				},
			})

			exec := upgrade.ExecutorV2{
				Root:    root,
				State:   t.TempDir(),
				Target:  target,
				Keys:    []string{pub},
				Runtime: rt,
			}

			// Seed initial generation.
			if _, err := exec.Apply(baseFiles, nil, nil, "seed-"+tc.name); err != nil {
				t.Fatalf("seed apply failed: %v", err)
			}
			initialGenBytes, err := os.ReadFile(filepath.Join(root, "active"))
			if err != nil {
				t.Fatal(err)
			}
			initialGen := strings.TrimSpace(string(initialGenBytes))
			started = nil
			edgeStartCount = 0
			upgrading = true

			// Apply utc-client v2 update.
			utcV2 := buildSignedUTCTestPkg(t, priv, target, "utc-client", "0.2.1", "utc-2", map[string]string{"bin/utcd": "#!/bin/sh\nexit 0\n", "bin/utc-edge": "#!/bin/sh\nexit 0\n"})
			tx, err := exec.Apply([]string{utcV2}, nil, nil, "upg-"+tc.name)
			if tc.wantRollback {
				if err == nil || tx.Phase != "ROLLED_BACK" {
					t.Fatalf("expected rollback, got tx=%+v err=%v", tx, err)
				}
				curGenBytes, _ := os.ReadFile(filepath.Join(root, "active"))
				if strings.TrimSpace(string(curGenBytes)) != initialGen {
					t.Fatalf("expected generation rolled back to %s, got %s", initialGen, strings.TrimSpace(string(curGenBytes)))
				}
			} else {
				if err != nil || tx.Phase != "COMMITTED" {
					t.Fatalf("expected COMMITTED, got tx=%+v err=%v", tx, err)
				}
			}

			if active["utcd"] != tc.utcdBefore {
				t.Fatalf("utcd active=%v, want %v", active["utcd"], tc.utcdBefore)
			}
			if active["utc-edge"] != tc.edgeBefore {
				t.Fatalf("utc-edge active=%v, want %v", active["utc-edge"], tc.edgeBefore)
			}
			if !tc.utcdBefore && containsString(started, "utcd") {
				t.Fatalf("utcd was unexpectedly started: %v", started)
			}
			if !tc.edgeBefore && containsString(started, "utc-edge") {
				t.Fatalf("utc-edge was unexpectedly started: %v", started)
			}
		})
	}
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
