//go:build !windows

package upgrade

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/mynet-club/mynet_agent/shared/utils"
)

func applyLabel(stage string) string { return "club.mynet." + filepath.Base(stage)[1:] }
func cleanupStage(stage string) {
	_ = os.RemoveAll(stage)
	if runtime.GOOS == "darwin" {
		// launchctl submit creates a KeepAlive job. Remove it last because launchd
		// may terminate this executor immediately after accepting the request.
		_ = runServiceCommand("/bin/launchctl", "remove", applyLabel(stage))
	}
}

func runServiceCommand(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", args[0], err, out)
	}
	return nil
}

func agentService(start bool) error {
	switch runtime.GOOS {
	case "linux":
		action := "stop"
		if start {
			action = "start"
		}
		return runServiceCommand("systemctl", action, utils.ServiceNameMynetd+".service")
	case "darwin":
		if start {
			return runServiceCommand("/bin/launchctl", "bootstrap", "system", "/Library/LaunchDaemons/"+utils.LaunchdLabelMynetd+".plist")
		}
		return runServiceCommand("/bin/launchctl", "bootout", "system/"+utils.LaunchdLabelMynetd)
	}
	return fmt.Errorf("unsupported Agent manager: %s", runtime.GOOS)
}

func launchApply(stage string, args []string) error {
	var err error
	if runtime.GOOS == "linux" {
		err = runServiceCommand(append([]string{"systemd-run", "--collect", "--quiet", "--"}, args...)...)
	} else {
		err = runServiceCommand(append([]string{"/bin/launchctl", "submit", "-l", applyLabel(stage), "--"}, args...)...)
	}
	return err
}
