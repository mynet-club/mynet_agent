package localapi

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRouterPairedUpgrade(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(filepath.Dir(exe), "openwrt-amd64")
	if err = os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("mynet", "cli")
	write("mynetd", "daemon")
	old, build := mcpRemoteExecOverride, openWrtBuild
	defer func() { mcpRemoteExecOverride = old; openWrtBuild = build }()
	cli, daemon := routerDigest([]byte("cli")), routerDigest([]byte("daemon"))
	openWrtBuild = "v2:" + cli + ":" + daemon
	s := NewServer(Config{})
	defer s.Close()
	writes := 0
	before := "dev " + strings.Repeat("a", 64) + " " + strings.Repeat("b", 64)
	after := "v2 " + cli + " " + daemon
	report := before + " 1 0 0 none"
	mcpRemoteExecOverride = func(_ context.Context, _, target string, _ int, _, body, script string) (string, error) {
		if target != "root@192.168.0.2" {
			t.Fatal("target changed")
		}
		if strings.HasPrefix(script, guardPlatformCheck) {
			return "MYNET_OPENWRT", nil
		}
		_, body, ok := strings.Cut(body, "\n")
		if !ok {
			t.Fatal("missing worker")
		}
		if strings.HasPrefix(script, "set -- 'apply'") {
			if !strings.HasPrefix(body, "\x1f\x8b") {
				t.Fatal("no archive")
			}
			writes++
			return "queued", nil
		}
		if body != "" {
			t.Fatal("unexpected upload")
		}
		return "17 " + strings.Repeat("c", 64) + " " + strings.Repeat("d", 64) + " " + report, nil
	}
	request := netArgs{"target": "root@192.168.0.2"}
	preview := workflow(t, s, "remote_upgrade", request)
	if preview["platform"] != "openwrt/amd64" || writes != 0 {
		t.Fatal(preview)
	}
	a := netArgs{"operation_id": preview["operation_id"], "confirm": true}
	write("mynet", "changed")
	result, bad := networkExecutorForTest(s, "remote_upgrade", a)
	if !bad || result.(netArgs)["state"] != "not_submitted" || workflow(t, s, "verify_operation", a)["state"] != "not_submitted" {
		t.Fatal(result)
	}
	if writes != 0 {
		t.Fatal("untrusted upload")
	}
	write("mynet", "cli")
	a["operation_id"] = workflow(t, s, "remote_upgrade", request)["operation_id"]
	if workflow(t, s, "remote_upgrade", a)["state"] != "queued" || writes != 1 {
		t.Fatal("not queued")
	}
	for _, step := range [][2]string{{after + " 1 1 1 pending", "pending"}, {after + " 1 0 1 verified", "verified"}, {before + " 1 0 1 restored", "auto_restored"}, {before + " 0 0 1 recovery_failed", "recovery_failed"}} {
		report = step[0]
		if got := workflow(t, s, "verify_operation", a)["state"]; got != step[1] {
			t.Fatalf("%v want %s", got, step[1])
		}
	}
}

func TestRouterReceiptReadOnly(t *testing.T) {
	old := mcpRemoteExecOverride
	defer func() { mcpRemoteExecOverride = old }()
	calls := 0
	mcpRemoteExecOverride = func(_ context.Context, _, _ string, _ int, _, body, script string) (string, error) {
		calls++
		if body != "" || strings.Contains(script, "restart") || !strings.Contains(script, "cmp -s") {
			t.Fatal("unexpected action")
		}
		return "recovery_failed 1 17 13122 true", nil
	}
	a := netArgs{"target": "root@192.168.0.2", "operation_id": "../invalid", "receipt_only": true}
	if _, bad := routerReceipt(a); !bad || calls != 0 {
		t.Fatal("invalid id")
	}
	a["operation_id"] = strings.Repeat("a", 32)
	v, bad := routerReceipt(a)
	if bad || calls != 1 {
		t.Fatal(v)
	}
	r := v.(netArgs)
	if r["state"] != "receipt_only" || r["identity_preserved"] != nil || r["matches_backup"] != true || r["device_result"] != "recovery_failed" {
		t.Fatal(r)
	}
}
