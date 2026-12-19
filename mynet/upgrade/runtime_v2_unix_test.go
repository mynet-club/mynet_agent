//go:build !windows

package upgrade

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"
)

func TestLaunchdUnloadAndRetry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	missing := errors.New("not loaded")
	var prints, starts, kicks int
	run := func(args ...string) error {
		switch args[0] {
		case "print":
			prints++
			if prints == 2 || prints == 4 {
				return missing
			}
		case "bootstrap":
			starts++
			if starts < 3 {
				return errors.New("busy")
			}
		case "kickstart":
			kicks++
			return errors.New("exit status 37")
		}
		return nil
	}
	if err := controlLaunchdV2(ctx, "stop", "test", run); err != nil || prints != 2 {
		t.Fatalf("unload: %v prints=%d", err, prints)
	}
	if err := startLaunchdV2(ctx, "system/test", "test.plist", run); err != nil || starts != 3 || kicks != 1 {
		t.Fatalf("start: %v attempts=%d kicks=%d", err, starts, kicks)
	}
}

func TestLaunchdIsolatedService(t *testing.T) {
	if runtime.GOOS != "darwin" || os.Getenv("MYNET_TEST_LAUNCHD") != "1" {
		t.Skip("requires isolated macOS test plist")
	}
	// Map only the test fixture, never a production daemon.
	const label = "club.mynet.test.rc161"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	run := func(args ...string) error { return exec.CommandContext(ctx, "/bin/launchctl", args...).Run() }
	for _, action := range []string{"start", "is-active", "stop", "start", "is-active", "stop"} {
		if err := controlLaunchdV2(ctx, action, label, run); err != nil {
			t.Fatalf("%s: %v", action, err)
		}
	}
}
