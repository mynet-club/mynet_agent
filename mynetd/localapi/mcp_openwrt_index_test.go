package localapi

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestOpenWrtUpgradeIndex(t *testing.T) {
	s := NewServer(Config{})
	defer s.Close()
	for _, series := range []string{"", "25.12", "invalid"} {
		v, bad := s.mcpGetRemoteInstallPlan(netArgs{"target_os": "openwrt", "arch": "x86_64", "action": "upgrade", "openwrt_pkg_mgr": "opkg", "sdk_series": series})
		if bad || v.(netArgs)["artifacts_resolved"] != false || v.(netArgs)["artifacts"] != nil {
			t.Fatal(v)
		}
	}
}
func TestOpenWrtLivePreview(t *testing.T) {
	target := os.Getenv("MYNET_TEST_OPENWRT_SSH")
	if target == "" {
		t.Skip()
	}
	t.Setenv("MYNET_HOME", t.TempDir())
	s := NewServer(Config{})
	defer s.Close()
	r, bad, _ := previewMCPViaHTTP(t, s, "remote_upgrade", netArgs{"target": target, "channel": "beta"}, nil)
	t.Log(r["state"], r["version"], r["target_version"], r["native_package"], r["error"])
	if r["dry_run"] == true && r["preview_only"] == true && r["trusted_confirmation_required"] == true && r["operation_id"] != nil && r["target_version"] != "" && r["component"] == "agent" && r["native_package"] != nil && !bad {
		return
	}
	if bad || r["state"] != "blocked" || r["artifacts_resolved"] != true || r["operation_id"] != nil {
		t.Fatal("unexpected preview")
	}
}

func TestOpenWrtLegacyPreviewBlocked(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	s := NewServer(Config{})
	defer s.Close()
	old := mcpRemoteExecOverride
	defer func() { mcpRemoteExecOverride = old }()
	mcpRemoteExecOverride = func(_ context.Context, _, _ string, _ int, _, body, script string) (string, error) {
		if body != "" || script != guardPlatformCheck+"mynet update --guarded preview --channel 'beta'" {
			t.Fatal("unexpected remote action")
		}
		return "MYNET_FACTS x86_64 24.10.7 apk 20848 no no yes 0.5.1-beta\nMYNET_OPENWRT", nil
	}
	v, bad := networkExecutorForTest(s, "remote_upgrade", netArgs{"target": "root@192.168.0.2", "channel": "beta"})
	r := v.(netArgs)
	if bad || r["state"] != "blocked" || r["operation_id"] != nil || r["artifacts_resolved"] != false || r["sdk_series"] != "24.10" || len(r["blockers"].([]string)) != 4 {
		t.Fatal(r)
	}
}

func TestOpenWrtLiveSignedPair(t *testing.T) {
	dir := os.Getenv("MYNET_TEST_OPENWRT_PACKAGE")
	if dir == "" {
		t.Skip()
	}
	t.Setenv("MYNET_HOME", t.TempDir())
	r, e := releaseRouter("24.10", "beta")
	if e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile(dir + "/agent.tgz")
	if e != nil {
		t.Fatal(e)
	}
	sig, e := os.ReadFile(dir + "/agent.sig")
	if e != nil {
		t.Fatal(e)
	}
	staged, e := r.release.verify(data, strings.TrimSpace(string(sig)))
	if e != nil {
		t.Fatal(e)
	}
	defer staged.Cleanup()
	data[0] ^= 1
	if _, e = r.release.verify(data, string(sig)); e == nil {
		t.Fatal("accepted altered archive")
	}
}
