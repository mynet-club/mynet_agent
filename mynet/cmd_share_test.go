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
	wantDefault := filepath.Join(desktopHome, "MyNetShare")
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
