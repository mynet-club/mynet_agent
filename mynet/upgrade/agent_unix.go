//go:build !windows

package upgrade

import (
	"context"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/shared/utils"
)

func applyLabel(stage string) string { return "club.mynet." + filepath.Base(stage)[1:] }
func cleanupStage(stage string) {
	_ = os.RemoveAll(stage)
	if runtime.GOOS == "darwin" {
		// Remove the system job last because launchd
		// may terminate this executor immediately after accepting the request.
		_ = runServiceCommand("/bin/launchctl", "bootout", "system/"+applyLabel(stage))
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

// submit inherits the login bootstrap domain even under sudo. A one-shot
// system job must be explicitly bootstrapped alongside the target daemon.
func applyPlist(stage string, args []string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>`)
	b.WriteString(html.EscapeString(applyLabel(stage)))
	b.WriteString(`</string><key>RunAtLoad</key><true/><key>KeepAlive</key><false/><key>ProgramArguments</key><array>`)
	for _, arg := range args {
		b.WriteString("<string>" + html.EscapeString(arg) + "</string>")
	}
	b.WriteString("</array></dict></plist>")
	return b.String()
}

func launchApply(stage string, args []string) error {
	if runtime.GOOS == "linux" {
		return runServiceCommand(append([]string{"systemd-run", "--collect", "--quiet", "--"}, args...)...)
	}
	plist := filepath.Join(stage, "apply.plist")
	if err := os.WriteFile(plist, []byte(applyPlist(stage, args)), 0600); err != nil {
		return err
	}
	return runServiceCommand("/bin/launchctl", "bootstrap", "system", plist)
}
