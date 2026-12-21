package main

import (
	"context"
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func confirmDesktopUpdate(parent context.Context, message string) error {
	ctx, cancel := context.WithTimeout(parent, 90*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/stat", "-f", "%u", "/dev/console").Output()
	uid := strings.TrimSpace(string(out))
	n, e := strconv.Atoi(uid)
	if err != nil || e != nil || n < 501 {
		return errors.New("no interactive user")
	}
	groups, err := exec.CommandContext(ctx, "/usr/bin/id", "-Gn", uid).Output()
	if err != nil || !strings.Contains(" "+strings.TrimSpace(string(groups))+" ", " admin ") {
		return errors.New("admin session required")
	}
	const script = `on run argv
set choice to display dialog (item 1 of argv) with title "MyNet Desktop" buttons {"取消", "安装更新"} default button "取消" cancel button "取消" giving up after 75
if (gave up of choice) is false and (button returned of choice) is "安装更新" then return "approved"
end run`
	out, err = exec.CommandContext(ctx, "/bin/launchctl", "asuser", uid, "/usr/bin/sudo", "-n", "-u", "#"+uid, "/usr/bin/osascript", "-e", script, "--", message).Output()
	if err != nil || strings.TrimSpace(string(out)) != "approved" {
		return errors.New("update not approved")
	}
	return nil
}
