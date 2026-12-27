package upgrade

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Exercise real launchd teardown without touching the system domain or MyNet.
func TestLaunchdUserService(t *testing.T) {
	if os.Getenv("MYNET_TEST_USER_LAUNCHD") != "1" {
		t.Skip("opt in with MYNET_TEST_USER_LAUNCHD=1")
	}
	dir := t.TempDir()
	label := fmt.Sprintf("club.mynet.test.user.%d.%d", os.Getpid(), time.Now().UnixNano())
	domain := fmt.Sprintf("gui/%d", os.Getuid())
	target := domain + "/" + label
	plist := filepath.Join(dir, label+".plist")
	content := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Label</key><string>%s</string>
<key>ProgramArguments</key><array><string>/bin/sleep</string><string>60</string></array>
<key>RunAtLoad</key><true/></dict></plist>`, label)
	if err := os.WriteFile(plist, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	run := func(args ...string) error {
		// Only translate the service domain. The production retry and stop logic
		// still performs the synchronous unload and checks for a surviving job.
		for i, arg := range args {
			switch arg {
			case "system":
				args[i] = domain
			case "system/" + label:
				args[i] = target
			case target, plist, "print", "bootstrap", "bootout", "kickstart", "-k":
			default:
				t.Fatalf("unrecognized fixture argument %q", arg)
			}
		}
		return exec.CommandContext(ctx, "/bin/launchctl", args...).Run()
	}
	if run("print", target) == nil {
		t.Fatal("unexpected existing job")
	}
	t.Cleanup(func() {
		if exec.Command("/bin/launchctl", "print", target).Run() == nil {
			if err := exec.Command("/bin/launchctl", "bootout", target).Run(); err != nil {
				t.Error(err)
			}
		}
	})
	for round := 1; round <= 2; round++ {
		if err := startLaunchdV2(ctx, "system/"+label, plist, run); err != nil {
			t.Fatal(err)
		}
		if err := controlLaunchdV2(ctx, "is-active", label, run); err != nil {
			t.Fatal(err)
		}
		for {
			data, err := exec.CommandContext(ctx, "/bin/launchctl", "print", target).Output()
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), "state = running") && strings.Contains(string(data), "program = /bin/sleep") {
				break
			}
			if ctx.Err() != nil {
				t.Fatal(ctx.Err())
			}
			time.Sleep(50 * time.Millisecond)
		}
		if err := controlLaunchdV2(ctx, "stop", label, run); err != nil {
			t.Fatal(err)
		}
		if ctx.Err() != nil || run("print", target) == nil {
			t.Fatal("unload not verified")
		}
		t.Logf("round %d: running, then unloaded", round)
	}
}
