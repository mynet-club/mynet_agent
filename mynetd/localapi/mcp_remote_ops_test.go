package localapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMCPRemoteInstallPlanLinuxAndOpenWrt(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	mux := http.NewServeMux()
	mux.HandleFunc("/d/apps.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"schema_version": "2",
			"products": map[string]any{
				"mynet-cli": map[string]any{"latest": "v0.5.0", "manifest_url": "/d/mynet-cli/manifest.json"},
				"gnb":       map[string]any{"latest": "v1.4.6", "manifest_url": "/d/gnb/manifest.json"},
				"luci":      map[string]any{"latest": "v0.5.0", "manifest_url": "/d/luci/manifest.json"},
			},
		})
	})
	mux.HandleFunc("/d/mynet-cli/manifest.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"latest_stable": "v0.5.0",
			"versions": map[string]any{
				"v0.5.0": map[string]any{
					"channel": "stable",
					"paused":  false,
					"artifacts": []map[string]any{
						{"os": "linux", "arch": "amd64", "file": "mynet-cli_linux_amd64_v0.5.0.tar.gz", "url": "https://example.invalid/files/mynet-cli_linux_amd64_v0.5.0.tar.gz", "sha256": "aaaa1111", "signature": "ok"},
						{"os": "openwrt", "arch": "arm64", "file": "mynet-cli_openwrt_arm64_v0.5.0.ipk", "url": "https://example.invalid/files/mynet-cli_openwrt_arm64_v0.5.0.ipk", "sha256": "bbbb2222", "signature": "ok"},
					},
				},
				"v0.5.1-rc.1": map[string]any{
					"channel": "beta",
					"paused":  false,
					"artifacts": []map[string]any{
						{"os": "linux", "arch": "amd64", "file": "mynet-cli_linux_amd64_v0.5.1-rc.1.tar.gz", "url": "https://example.invalid/files/mynet-cli_linux_amd64_v0.5.1-rc.1.tar.gz", "sha256": "cccc3333"},
					},
				},
				"v0.6.0": map[string]any{
					"channel": "stable",
					"paused":  true,
					"artifacts": []map[string]any{
						{"os": "linux", "arch": "amd64", "file": "mynet-cli_linux_amd64_v0.6.0.tar.gz", "url": "https://example.invalid/files/mynet-cli_linux_amd64_v0.6.0.tar.gz"},
					},
				},
			},
		})
	})
	mux.HandleFunc("/d/gnb/manifest.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"latest_stable": "v1.4.6",
			"versions": map[string]any{
				"v1.4.6": map[string]any{
					"channel": "stable",
					"artifacts": []map[string]any{
						{"os": "linux", "arch": "amd64", "file": "gnb_linux_amd64_v1.4.6.tar.gz", "url": "https://example.invalid/files/gnb_linux_amd64_v1.4.6.tar.gz"},
						{"os": "linux", "arch": "arm64", "file": "gnb_linux_arm64_v1.4.6.tar.gz", "url": "https://example.invalid/files/gnb_linux_arm64_v1.4.6.tar.gz"},
						{"os": "openwrt", "arch": "arm64", "file": "gnb_openwrt_arm64_v1.4.6.tgz", "url": "https://example.invalid/files/gnb_openwrt_arm64_v1.4.6.tgz"},
					},
				},
			},
		})
	})
	mux.HandleFunc("/d/luci/manifest.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"latest_stable": "v0.5.0",
			"versions": map[string]any{
				"v0.5.0": map[string]any{
					"channel": "stable",
					"artifacts": []map[string]any{
						{"os": "openwrt", "arch": "all", "file": "luci-app-mynet_0.5.0_all.ipk", "url": "https://example.invalid/files/luci-app-mynet_0.5.0_all.ipk"},
					},
				},
			},
		})
	})
	ctlSrv := httptest.NewServer(mux)
	defer ctlSrv.Close()

	prevBase := mcpCTLBaseURLOverride
	prevClient := mcpCTLHTTPClient
	mcpCTLBaseURLOverride = ctlSrv.URL
	mcpCTLHTTPClient = ctlSrv.Client()
	defer func() {
		mcpCTLBaseURLOverride = prevBase
		mcpCTLHTTPClient = prevClient
	}()

	s := NewServer(Config{})

	rec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      101,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "get_remote_install_plan",
			"arguments": map[string]any{"target_os": "linux", "arch": "x86_64", "action": "install"},
		},
	})
	body := rec.Body.String()
	if rec.Code != http.StatusOK || strings.Contains(body, `"isError":true`) {
		t.Fatalf("linux install plan failed: %s", body)
	}
	if !strings.Contains(body, "mynet-cli_linux_amd64_v0.5.0.tar.gz") || strings.Contains(body, "v0.6.0") || strings.Contains(body, "v0.5.1-rc.1") {
		t.Fatalf("unexpected stable selection: %s", body)
	}
	if !strings.Contains(body, "node_issue_claim_token") {
		t.Fatalf("missing claim token guidance: %s", body)
	}

	s.UpgradeStatus = func() UpgradeStatusResponse { return UpgradeStatusResponse{Channel: "beta"} }
	plan, failed := s.mcpGetRemoteInstallPlan(map[string]any{"target_os": "linux", "arch": "amd64"})
	if failed || plan.(map[string]any)["channel"] != "beta" {
		t.Fatalf("unexpected inherited plan: %v", plan)
	}
	s.UpgradeStatus = nil
	betaRec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      102,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "get_remote_install_plan",
			"arguments": map[string]any{"target_os": "linux", "arch": "amd64", "channel": "beta", "action": "upgrade"},
		},
	})
	if !strings.Contains(betaRec.Body.String(), "mynet-cli_linux_amd64_v0.5.1-rc.1.tar.gz") || !strings.Contains(betaRec.Body.String(), "mynet update") {
		t.Fatalf("unexpected beta upgrade plan: %s", betaRec.Body.String())
	}

	owRec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      103,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "get_remote_install_plan",
			"arguments": map[string]any{"target_os": "openwrt", "arch": "aarch64_cortex-a53", "openwrt_pkg_mgr": "apk"},
		},
	})
	owBody := owRec.Body.String()
	if strings.Contains(owBody, ".ipk") || strings.Contains(owBody, ".tgz") ||
		!strings.Contains(owBody, "apk add") || !strings.Contains(owBody, "/overlay") {
		t.Fatalf("unexpected apk plan: %s", owBody)
	}
	opkg, failed := s.mcpGetRemoteInstallPlan(map[string]any{"target_os": "openwrt", "arch": "arm64", "openwrt_pkg_mgr": "opkg"})
	bodyBytes, _ := json.Marshal(opkg)
	if failed || !strings.Contains(string(bodyBytes), "mynet-cli_openwrt_arm64_v0.5.0.ipk") ||
		!strings.Contains(string(bodyBytes), "luci-app-mynet_0.5.0_all.ipk") || strings.Contains(string(bodyBytes), ".tgz") ||
		opkg.(map[string]any)["artifacts_resolved"] != false {
		t.Fatalf("unexpected opkg plan: %s", bodyBytes)
	}

	badRec := postMCP(t, s.mux, "127.0.0.1:8096", map[string]any{
		"jsonrpc": "2.0",
		"id":      104,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "get_remote_install_plan",
			"arguments": map[string]any{"target_os": "freebsd", "arch": "amd64"},
		},
	})
	if !strings.Contains(badRec.Body.String(), `"isError":true`) {
		t.Fatalf("expected isError=true for invalid target_os: %s", badRec.Body.String())
	}
}

func TestRemoteInstallChannelPolicy(t *testing.T) {
	s := NewServer(Config{})
	for _, tc := range []struct{ configured, explicit, want string }{
		{"", "", "stable"}, {"stable", "", "stable"}, {"beta", "", "beta"},
		{"dev", " ", "dev"}, {"beta", " Stable ", "stable"}, {"stable", "beta", "beta"},
	} {
		s.UpgradeStatus = func() UpgradeStatusResponse { return UpgradeStatusResponse{Channel: tc.configured} }
		got, err := s.remoteInstallChannel(tc.explicit)
		if err != nil || got != tc.want {
			t.Fatalf("%+v got %q, %v", tc, got, err)
		}
		for _, call := range []func(map[string]any) (any, bool){s.mcpRemoteDeployNode, s.mcpRemoteDeployOpenWrt} {
			resp, failed := call(map[string]any{"channel": tc.explicit, "node_name": "test-node"})
			if failed {
				t.Fatal(resp)
			}
			qs := resp.(map[string]any)["questions"].([]remoteDeployQuestion)
			found := false
			for _, q := range qs {
				if q.Field == "channel" {
					found = true
					if q.Default != tc.want {
						t.Fatalf("unexpected channel: %+v", q)
					}
				}
			}
			if found != (strings.TrimSpace(tc.explicit) == "") {
				t.Fatalf("unexpected questions: %+v", qs)
			}
		}
	}
	if _, err := s.remoteInstallChannel("invalid"); err == nil {
		t.Fatal("invalid channel accepted")
	}
}

func TestRemoteRCOrderingAndUpgradeChannel(t *testing.T) {
	var manifest ctlProductManifest
	if err := json.Unmarshal([]byte(`{"versions":{
		"v0.5.0-rc.9":{"channel":"beta","artifacts":[{"os":"linux","arch":"amd64","url":"https://example.invalid/9"}]},
		"v0.5.0-rc.10":{"channel":"beta","artifacts":[{"os":"linux","arch":"amd64","url":"https://example.invalid/10"}]}
	}}`), &manifest); err != nil {
		t.Fatal(err)
	}
	got, ok := pickBestRemoteArtifact("mynet-cli", &manifest, "linux", "amd64", "beta", "")
	if !ok || got.Version != "v0.5.0-rc.10" {
		t.Fatal(got)
	}
	if _, ok := pickBestRemoteArtifact("mynet-cli", &manifest, "linux", "amd64", "stable", ""); ok {
		t.Fatal("stable selected a prerelease")
	}
	for _, target := range []string{"linux", "openwrt"} {
		steps := strings.Join(buildRemoteSteps(target, "upgrade", "auto", "", "beta"), " ")
		if strings.Count(steps, "--channel beta") != 2 {
			t.Fatal(steps)
		}
	}
}
