package mynet

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func hookListenFromCommand(command string) string {
	const marker = " proxy dns-hook start --listen "
	exe, addr, ok := strings.Cut(strings.TrimSpace(command), marker)
	base := filepath.Base(strings.Trim(exe, "\""))
	if !ok || (base != "mynet" && !strings.EqualFold(base, "mynet.exe")) {
		return ""
	}
	addr = strings.Trim(addr, "\"")
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return ""
	}
	return addr
}

func activeHookListener() (string, error) {
	if !isPCDNSPlatform() {
		return "", nil
	}
	raw, _ := os.ReadFile(dnsHookWatchFile())
	watch, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
	for _, pid := range []int{watch, readHookPID()} {
		if pid <= 0 || !processAlive(pid) {
			continue
		}
		out, err := hookCommand(pid)
		if err != nil && processAlive(pid) {
			return "", fmt.Errorf("inspect DNS hook: %w", err)
		}
		if addr := hookListenFromCommand(out); addr != "" {
			return addr, nil
		}
	}
	return "", nil
}

// UpgradeDNSHook runs the active generation's mynet, never the updater itself.
// A start request can succeed while waiting for a tunnel, so verify the worker.
func UpgradeDNSHook(action, bin, listen string) (string, error) {
	current, err := activeHookListener()
	if err != nil || action == "inspect" {
		return current, err
	}
	args := []string{"proxy", "dns-hook"}
	switch action {
	case "stop":
		if current == "" {
			return "", nil
		}
		if current != listen {
			return "", fmt.Errorf("DNS hook listener changed during upgrade")
		}
		args = append(args, "stop", "--preserve-intent")
	case "start":
		if !isPCDNSPlatform() || !DNSHookWanted() || hookDNSInterrupted() {
			return "", nil
		}
		if _, _, err := net.SplitHostPort(listen); err != nil {
			return "", err
		}
		args = append(args, "start", "--resume", "--listen", listen)
	default:
		return "", fmt.Errorf("unknown DNS hook action %q", action)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, bin, args...).Run(); err != nil {
		return "", fmt.Errorf("DNS hook %s: %w", action, err)
	}
	after, err := activeHookListener()
	if err != nil {
		return "", err
	}
	if action == "stop" && after != "" {
		return "", fmt.Errorf("DNS hook still running")
	}
	if action == "start" && DNSHookWanted() && !hookDNSInterrupted() && (after != listen || !dnsHookRunning()) {
		return "", fmt.Errorf("DNS hook failed to resume")
	}
	return after, nil
}
