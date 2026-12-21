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
	session, err := exec.CommandContext(ctx, "/usr/bin/loginctl", "show-seat", "seat0", "-p", "ActiveSession", "--value").Output()
	if err != nil || len(strings.TrimSpace(string(session))) == 0 {
		return errors.New("no active session")
	}
	out, err := exec.CommandContext(ctx, "/usr/bin/loginctl", "show-session", strings.TrimSpace(string(session)), "-p", "User", "--value").Output()
	uid := strings.TrimSpace(string(out))
	n, e := strconv.Atoi(uid)
	if err != nil || e != nil || n < 1000 {
		return errors.New("no console user")
	}
	groups, err := exec.CommandContext(ctx, "/usr/bin/id", "-Gn", uid).Output()
	list := " " + strings.TrimSpace(string(groups)) + " "
	if err != nil || !(strings.Contains(list, " sudo ") || strings.Contains(list, " wheel ")) {
		return errors.New("admin session required")
	}
	return exec.CommandContext(ctx, "/usr/bin/systemd-run", "--machine="+uid+"@.host", "--user", "--wait", "--collect", "/usr/bin/zenity", "--question", "--no-markup", "--default-cancel", "--timeout=75", "--title=MyNet Desktop", "--text="+message).Run()
}
