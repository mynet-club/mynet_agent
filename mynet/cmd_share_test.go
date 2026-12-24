package mynet

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func captureShareStdout(t *testing.T, fn func() int) (int, string) {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	code := fn()
	_ = w.Close()
	os.Stdout = orig
	b, _ := io.ReadAll(r)
	_ = r.Close()
	return code, string(b)
}

func TestShareExpandPathForUser(t *testing.T) {
	user := shareDesktopUser{Username: "alice", HomeDir: "/Users/Alice Smith"}
	cases := []struct {
		in   string
		want string
	}{
		{"~", "/Users/Alice Smith"},
		{"~/MyNet 共享", "/Users/Alice Smith/MyNet 共享"},
		{"~/dir with 'single' \"double\" quotes", "/Users/Alice Smith/dir with 'single' \"double\" quotes"},
		{"/tmp/custom-share", "/tmp/custom-share"},
	}
	for _, tc := range cases {
		got := expandSharePathForUser(tc.in, user)
		if got != tc.want {
			t.Fatalf("expandSharePathForUser(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// H02: macOS dscl output with spaces in HomeDir must not be truncated
	dsclOut := "NFSHomeDirectory: /Users/Alice Smith\n"
	if got := parseDSCLHomeDir(dsclOut); got != "/Users/Alice Smith" {
		t.Fatalf("parseDSCLHomeDir = %q, want %q", got, "/Users/Alice Smith")
	}
}

func TestShareDefaultAndConfigUseDesktopUserHome(t *testing.T) {
	mynetHome := t.TempDir()
	desktopHome := filepath.Join(t.TempDir(), "Alice Smith")
	t.Setenv("MYNET_HOME", mynetHome)

	origUserFn := shareDesktopUserFn
	origEnsureFn := shareEnsureDirFn
	t.Cleanup(func() {
		shareDesktopUserFn = origUserFn
		shareEnsureDirFn = origEnsureFn
	})

	shareDesktopUserFn = func() (shareDesktopUser, error) {
		return shareDesktopUser{Username: "alice", HomeDir: desktopHome}, nil
	}

	var ensuredDir string
	var ensuredUser shareDesktopUser
	shareEnsureDirFn = func(dir string, user shareDesktopUser) error {
		ensuredDir = dir
		ensuredUser = user
		return os.MkdirAll(dir, 0o755)
	}

	// defaultShareDir uses desktop user home, not daemon root home
	wantDefault := filepath.Join(desktopHome, "Documents", "MyNet", "Share")
	if got := defaultShareDir(); got != wantDefault {
		t.Fatalf("defaultShareDir() = %q, want %q", got, wantDefault)
	}

	// Existing saved custom path must be preserved even after default dir changed
	customLegacyPath := filepath.Join(desktopHome, "MyNet 共享")
	if err := saveShareConfig(ShareConfig{
		Enabled:      true,
		AllowFriends: false,
		Path:         customLegacyPath,
		ShareName:    "MyNetShare",
		Username:     "mynetshare",
	}); err != nil {
		t.Fatal(err)
	}
	loaded := loadShareConfig()
	if loaded.Path != customLegacyPath {
		t.Fatalf("loadShareConfig() overwrote existing path: got %q, want %q", loaded.Path, customLegacyPath)
	}

	// cmdShareConfig expands ~/ against desktop user home and passes user to ensureShareDirFn
	code, out := captureShareStdout(t, func() int {
		return cmdShareConfig([]string{"--path", `~/MyNet 共享 "测试" 'a'`})
	})
	if code != 0 {
		t.Fatalf("cmdShareConfig failed: code=%d out=%s", code, out)
	}
	wantPath := filepath.Join(desktopHome, `MyNet 共享 "测试" 'a'`)
	if ensuredDir != wantPath || ensuredUser.Username != "alice" {
		t.Fatalf("ensureDir got (%q, %+v), want (%q, alice)", ensuredDir, ensuredUser, wantPath)
	}
	// Verify directory exists and is writable
	probeFile := filepath.Join(wantPath, "write-check.txt")
	if err := os.WriteFile(probeFile, []byte("ok"), 0o600); err != nil {
		t.Fatalf("created share dir not writable: %v", err)
	}
}

func TestShareOpenStates(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("MYNET_HOME", tmpHome)
	shareDir := filepath.Join(tmpHome, "MyNet 共享 'test'")
	if err := saveShareConfig(ShareConfig{
		Enabled:      false,
		AllowFriends: true,
		Path:         shareDir,
		ShareName:    "MyNetShare",
		Username:     "mynetshare",
	}); err != nil {
		t.Fatal(err)
	}

	origUserFn := shareDesktopUserFn
	origRunFn := shareOpenExecRunnerFn
	origTimeout := shareOpenTimeout
	t.Cleanup(func() {
		shareDesktopUserFn = origUserFn
		shareOpenExecRunnerFn = origRunFn
		shareOpenTimeout = origTimeout
	})

	// H03: no desktop session
	shareDesktopUserFn = func() (shareDesktopUser, error) {
		return shareDesktopUser{}, errors.New("SHARE_NO_DESKTOP_SESSION")
	}
	code, out := captureShareStdout(t, cmdShareOpen)
	if code == 0 {
		t.Fatalf("expected non-zero exit for no desktop session, got output: %s", out)
	}
	var res shareOpenResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("invalid json: %v (%s)", err, out)
	}
	if res.Opened || res.ErrorCode != "SHARE_NO_DESKTOP_SESSION" {
		t.Fatalf("unexpected no-session result: %+v", res)
	}

	// H02: success passes raw path with spaces/quotes/CJK as single argument
	shareDesktopUserFn = func() (shareDesktopUser, error) {
		return shareDesktopUser{Username: "alice", HomeDir: tmpHome}, nil
	}
	var receivedDir string
	shareOpenExecRunnerFn = func(ctx context.Context, user shareDesktopUser, dir string) (bool, bool, error) {
		receivedDir = dir
		return true, false, nil
	}
	code, out = captureShareStdout(t, cmdShareOpen)
	if code != 0 {
		t.Fatalf("expected 0 exit, got %d (%s)", code, out)
	}
	if receivedDir != shareDir {
		t.Fatalf("path mutated: got %q, want %q", receivedDir, shareDir)
	}
	res = shareOpenResult{}
	_ = json.Unmarshal([]byte(out), &res)
	if !res.Opened || res.LaunchRequested {
		t.Fatalf("unexpected open success result: %+v", res)
	}

	// H03: launch requested (not confirmed opened)
	shareOpenExecRunnerFn = func(ctx context.Context, user shareDesktopUser, dir string) (bool, bool, error) {
		return false, true, nil
	}
	code, out = captureShareStdout(t, cmdShareOpen)
	if code != 0 {
		t.Fatalf("expected 0 exit for launch_requested, got %d (%s)", code, out)
	}
	res = shareOpenResult{}
	_ = json.Unmarshal([]byte(out), &res)
	if res.Opened || !res.LaunchRequested {
		t.Fatalf("expected opened=false launch_requested=true, got %+v", res)
	}

	// H03: timeout
	shareOpenTimeout = 30 * time.Millisecond
	shareOpenExecRunnerFn = func(ctx context.Context, user shareDesktopUser, dir string) (bool, bool, error) {
		<-ctx.Done()
		return false, false, ctx.Err()
	}
	code, out = captureShareStdout(t, cmdShareOpen)
	if code == 0 {
		t.Fatalf("expected non-zero exit on timeout")
	}
	res = shareOpenResult{}
	_ = json.Unmarshal([]byte(out), &res)
	if res.Opened || res.ErrorCode != "SHARE_OPEN_TIMEOUT" {
		t.Fatalf("expected SHARE_OPEN_TIMEOUT, got %+v", res)
	}

	// H03: permission denied
	shareOpenTimeout = 2 * time.Second
	shareOpenExecRunnerFn = func(ctx context.Context, user shareDesktopUser, dir string) (bool, bool, error) {
		return false, false, os.ErrPermission
	}
	code, out = captureShareStdout(t, cmdShareOpen)
	if code == 0 || !strings.Contains(out, "SHARE_PERMISSION_DENIED") {
		t.Fatalf("expected SHARE_PERMISSION_DENIED, got code=%d out=%s", code, out)
	}
}

func TestShareExistingDirectoryAndSymlink(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "已有 '目录'")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	u := shareDesktopUser{HomeDir: home}
	if err := ensureShareDirForUser(dir, u); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(dir)
	if err != nil || !os.SameFile(before, after) || after.Mode() != before.Mode() {
		t.Fatal("existing directory changed")
	}
	link := filepath.Join(home, "alias")
	if err := os.Symlink(dir, link); err != nil {
		t.Skip(err)
	}
	if ensureShareDirForUser(link, u) == nil {
		t.Fatal("accepted symlink")
	}
}

func TestShareLauncherExit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX launcher")
	}
	for _, script := range []string{"exit 1", "exec sleep 2"} {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		_, requested, err := observeShareLauncher(ctx, exec.Command("sh", "-c", script))
		cancel()
		if err == nil || requested {
			t.Fatalf("unexpected launch success: %s", script)
		}
	}
}

func TestShareMountIdentity(t *testing.T) {
	dir := "/Users/李 四/Documents/MyNet/10.0.0.8"
	for _, list := range []string{
		"//alice@10.0.0.8/MyNetShare on " + dir + " (smbfs, nodev, nosuid)",
		"//10.0.0.8/MyNetShare on " + dir + " type cifs (rw,nosuid)",
	} {
		if ok, busy := mountStatus(list, dir, "10.0.0.8", "MyNetShare"); !ok || !busy {
			t.Fatal(list)
		}
		if ok, busy := mountStatus(list, dir, "10.0.0.9", "MyNetShare"); ok || !busy {
			t.Fatal(list)
		}
		if ok, busy := mountStatus(list, dir, "10.0.0.8", "Other"); ok || !busy {
			t.Fatal(list)
		}
		if ok, busy := mountStatus(list, dir+"1", "10.0.0.8", "MyNetShare"); ok || busy {
			t.Fatal(list)
		}
	}
}

func TestShareSingleDirectoryPolicy(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	home := t.TempDir()
	docs := filepath.Join(home, "文档")
	old := shareDesktopUserFn
	t.Cleanup(func() { shareDesktopUserFn = old })
	shareDesktopUserFn = func() (shareDesktopUser, error) { return shareDesktopUser{HomeDir: home, Documents: docs}, nil }
	cfg := loadShareConfig()
	if cfg.Path != filepath.Join(docs, "MyNet", "Share") || cfg.Writable {
		t.Fatal(cfg)
	}
	if _, _, ok, err := startPlatformSMB(cfg, "10.0.0.1"); ok || err == nil {
		t.Fatal("empty allowlist")
	}
	for _, ip := range []string{"0.0.0.0", "127.0.0.1", "10.1.1.1/24", "10.1.1.1\n", "../bad", "*"} {
		if validPeer(ip) {
			t.Fatal(ip)
		}
	}
	if code, _ := captureShareStdout(t, func() int {
		return cmdShareConfig([]string{"--writable", "true", "--allowed-ips", "10.0.0.2,10.0.0.3"})
	}); code != 0 {
		t.Fatal(code)
	}
	saved := loadShareConfig()
	if !saved.Writable || len(saved.AllowedIPs) != 2 || saved.Path != cfg.Path {
		t.Fatal(saved)
	}
}

func TestShareRefusesNonEmptyMountPoint(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	}
	docs := t.TempDir()
	dir := filepath.Join(docs, "MyNet", "10.0.0.8")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "existing.txt")
	if err := os.WriteFile(file, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := mountPeerDirectory(shareDesktopUser{HomeDir: docs, Documents: docs}, "10.0.0.8", "MyNetShare", "", ""); err == nil {
		t.Fatal("occupied directory accepted")
	}
	if data, err := os.ReadFile(file); err != nil || string(data) != "keep" {
		t.Fatal("existing file hidden")
	}
}

func TestShareMacLegacyRecord(t *testing.T) {
	cfg := ShareConfig{Path: "/Users/alice/MyNet 共享", ShareName: "MyNetShare"}
	raw := []byte(`{"MyNet 共享":{"path":"/Users/alice/MyNet 共享","smb_name":"MyNetShare"}}`)
	if v, err := macShareRecord(raw, cfg); err != nil || v != "MyNet 共享" {
		t.Fatal(v, err)
	}
	cfg.Path = "/Users/alice/Other"
	if _, err := macShareRecord(raw, cfg); err == nil {
		t.Fatal("unrelated share matched")
	}
	if _, err := macShareRecord([]byte("invalid"), cfg); err == nil {
		t.Fatal("invalid share listing accepted")
	}
}

func TestShareMountFailureGuidance(t *testing.T) {
	if netFSResult("0\n") != nil {
		t.Fatal("failed successful mount")
	}
	for value, want := range map[string]string{"80": "SHARE_AUTH_DENIED", "-128": "SHARE_LOGIN_CANCELLED", "2": "SHARE_NOT_FOUND", "16": "SHARE_MOUNT_BUSY", "60": "SHARE_CONNECTION_LOST", "45": "SHARE_NETFS_FAILED"} {
		if got := describeMountFailure(netFSResult(value)); got.code != want {
			t.Fatal(value, got)
		}
	}
	if got := describeMountFailure(errors.New("private diagnostic")); strings.Contains(got.guidance, "private") {
		t.Fatal(got)
	}
	if got := describeMountFailure(context.DeadlineExceeded); got.code != "SHARE_MOUNT_TIMEOUT" {
		t.Fatal(got)
	}
}

func TestParseWindowsMountError(t *testing.T) {
	cases := []struct {
		name     string
		output   string
		hadCreds bool
		wantCode string
	}{
		{"auth required without creds", "MYNET_WIN32:1326\nLogon failure", false, "SHARE_AUTH_REQUIRED"},
		{"auth denied with creds", "MYNET_WIN32:1326\nLogon failure", true, "SHARE_AUTH_DENIED"},
		{"access denied without creds", "MYNET_WIN32:5\nAccess is denied", false, "SHARE_AUTH_REQUIRED"},
		{"not found 53", "MYNET_WIN32:53\nNetwork path was not found", false, "SHARE_NOT_FOUND"},
		{"not found 67", "MYNET_WIN32:67\nNetwork name cannot be found", false, "SHARE_NOT_FOUND"},
		{"session conflict 1219", "MYNET_WIN32:1219\nMultiple connections to a server", true, "SHARE_SESSION_CONFLICT"},
		{"unavailable marker", "MYNET_ERR:UNAVAILABLE", false, "SHARE_NOT_FOUND"},
		{"connection lost", "MYNET_WIN32:1231\nNetwork location cannot be reached", false, "SHARE_CONNECTION_LOST"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := describeMountFailure(parseWindowsMountError(tc.output, tc.hadCreds))
			if got.code != tc.wantCode {
				t.Fatalf("parseWindowsMountError(%q, %v) = %s, want %s", tc.output, tc.hadCreds, got.code, tc.wantCode)
			}
		})
	}
}

func TestParsePOSIXAndWindowsMounts(t *testing.T) {
	root := "/Users/alice/Documents/MyNet"
	list := strings.Join([]string{
		"//alice@10.244.0.8/MyNetShare on /Users/alice/Documents/MyNet/10.244.0.8/MyNetShare (smbfs, nodev, nosuid)",
		"//10.244.0.9/Docs on /Users/alice/Documents/MyNet/10.244.0.9 type cifs (rw,nosuid)",
		"//10.244.0.10/Other on /Volumes/Other (smbfs, nodev)",
	}, "\n")
	entries := parsePOSIXMounts(list, root, "macos_netfs")
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries under root, got %d: %+v", len(entries), entries)
	}
	if entries[0].VIP != "10.244.0.8" || entries[0].ShareName != "MyNetShare" || entries[0].Backend != "macos_netfs" {
		t.Fatalf("unexpected entry[0]: %+v", entries[0])
	}
	if entries[1].VIP != "10.244.0.9" || entries[1].ShareName != "Docs" {
		t.Fatalf("unexpected entry[1]: %+v", entries[1])
	}

	// Single object JSON (PowerShell ConvertTo-Json behavior for 1 item)
	winSingle := []byte(`{"RemotePath":"\\\\10.244.0.8\\MyNetShare","Status":"OK"}`)
	w1 := parseWindowsSmbMappings(winSingle)
	if len(w1) != 1 || w1[0].VIP != "10.244.0.8" || w1[0].ShareName != "MyNetShare" || w1[0].Path != `\\10.244.0.8\MyNetShare` {
		t.Fatalf("unexpected winSingle: %+v", w1)
	}
	// Array JSON with non-IP entry filtered out
	winArr := []byte(`[{"RemotePath":"\\\\10.244.0.8\\ShareA","Status":"OK"},{"RemotePath":"\\\\fileserver\\Public","Status":"OK"}]`)
	w2 := parseWindowsSmbMappings(winArr)
	if len(w2) != 1 || w2[0].ShareName != "ShareA" {
		t.Fatalf("unexpected winArr: %+v", w2)
	}
}
