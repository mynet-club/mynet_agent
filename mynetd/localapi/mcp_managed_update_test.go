package localapi

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/upgrade" // GUARD-OK 仅构造远端 CLI 的计划和事务回执测试夹具
)

func TestManagedRemotePlan(t *testing.T) {
	old := mcpRemoteExecOverride
	defer func() { mcpRemoteExecOverride = old }()
	for _, root := range []string{"/opt/mynet", "/usr/lib/mynet"} {
		t.Run(root, func(t *testing.T) {
			p := upgradeProof{Node: "17", Version: "0.5.0", Public: strings.Repeat("a", 64), Storage: strings.Repeat("b", 64), Platform: "linux/amd64", Channel: "beta", Healthy: true}
			if root != "/opt/mynet" {
				p.Platform = "openwrt/amd64"
			}
			plan := upgrade.PlanV2{ID: strings.Repeat("c", 64), Channel: "beta", Generation: "gen-old", ExpiresAt: time.Now().Add(time.Hour), Strategy: "components", Availability: "updates_available", RequestedPackage: "mynet-agent", Changes: []upgrade.ChangeV2{{Package: "mynet-agent", From: p.Version, To: "0.5.1"}}}
			var tx upgrade.TransactionV2
			writes := 0
			op := networkOperation{id: "unit-test", channel: "beta"}
			mcpRemoteExecOverride = func(_ context.Context, _, _ string, _ int, _, stdin, script string) (string, error) {
				if stdin != "" {
					t.Fatal("unexpected upload")
				}
				if strings.HasPrefix(script, guardPlatformCheck) {
					return "MYNET_MANAGED " + root, nil
				}
				if !strings.Contains(script, root+"/bin/mynet update ") {
					t.Fatal(script)
				}
				var result any
				switch {
				case strings.HasSuffix(script, "--guarded inspect"):
					result = p
				case strings.HasSuffix(script, "--v2-status"):
					result = tx
				case strings.HasSuffix(script, "--plan --component agent --channel beta"):
					result = plan
				case strings.Contains(script, "--confirm --service-queue"):
					writes++
					if writes == 1 && !strings.Contains(script, "--plan-id "+plan.ID+" --generation gen-old") {
						t.Fatal(script)
					}
					if writes == 2 && !strings.Contains(script, "--rollback --generation gen-new") {
						t.Fatal(script)
					}
					return `{"phase":"QUEUED"}`, nil
				default:
					t.Fatal(script)
				}
				b, _ := json.Marshal(result)
				return string(b), nil
			}
			before, e := op.guard("preview", "")
			if e != nil || writes != 0 || before.Target != "0.5.1" {
				t.Fatal(before, e)
			}
			op.before = before
			plan.Generation = "gen-other"
			if _, e = op.guard("apply", before.Plan); e == nil || writes != 0 {
				t.Fatal("generation drift")
			}
			plan.Generation = "gen-old"
			if _, e = op.guard("apply", before.Plan); e != nil || writes != 1 {
				t.Fatal(e)
			}
			p.Version = before.Target
			tx = upgrade.TransactionV2{Phase: "COMMITTED", Key: "mcp-" + op.id, Plan: plan.ID, Old: plan.Generation, Next: "gen-new"}
			after, e := op.guard("inspect", "")
			if e != nil || !after.Rollback || !after.Healthy {
				t.Fatal(e, after)
			}
			op.rollbackPlan = after.Plan
			if _, e = op.guard("rollback", after.Plan); e != nil || writes != 2 {
				t.Fatal(e)
			}
		})
	}
}

func TestFreshInstallRejectsExisting(t *testing.T) {
	for _, platform := range []string{"linux", "openwrt"} {
		resp := netArgs{"preflight_ok": true}
		installPreflight(resp, map[string]string{"existing_mynet": "0.5.1", "fresh_host": "no"}, platform, "beta")
		if resp["preflight_ok"] != false || resp["installer_url"] != nil {
			t.Fatal(resp)
		}
	}
	if _, _, e := officialInstaller("linux", "beta;exit"); e == nil {
		t.Fatal("invalid channel")
	}
}

func TestLiveInstallerPreviewOnly(t *testing.T) {
	if os.Getenv("MYNET_TEST_INSTALL_PREVIEW") == "" {
		t.Skip()
	}
	t.Setenv("MYNET_HOME", t.TempDir())
	for _, platform := range []string{"linux", "openwrt"} {
		pf := map[string]string{"fresh_host": "yes", "existing_mynet": "none", "os": "Linux", "init": "systemd", "arch": "x86_64", "series": "24.10", "pkg_mgr": "opkg"}
		resp := netArgs{"preflight_ok": true}
		installPreflight(resp, pf, platform, "beta")
		if resp["preflight_ok"] != true || resp["installer_sha256"] == nil {
			t.Fatal(resp)
		}
		calls := 0
		mock := func(_ context.Context, _, _ string, _ int, _, body, script string) (string, error) {
			calls++
			if routerDigest([]byte(body)) != resp["installer_sha256"] || !strings.Contains(script, "fresh_host || exit") || !strings.Contains(script, "sha256sum -c") || strings.Contains(script, "--skip-onboard") != (platform == "linux") {
				t.Fatal("unsafe install")
			}
			return "0.5.1-rc.24", nil
		}
		if _, e := runOfficialInstaller(mock, "ssh", "test", 22, "", platform, "beta", "", resp["installer_sha256"].(string)); e != nil || calls != 1 {
			t.Fatal(e)
		}
	}
}
