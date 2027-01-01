//go:build !windows

package mynet

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func hookDetachedAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	return err == nil && p.Signal(syscall.Signal(0)) == nil
}

func lockDNSHookControl(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

func hookWorkerOwned(pid int) bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	out, err := hookCommand(pid)
	return err == nil && strings.Contains(out, exe) && strings.Contains(out, "proxy dns-hook start")
}

func hookCommand(pid int) (string, error) {
	id := strconv.Itoa(pid)
	if runtime.GOOS == "linux" {
		data, err := os.ReadFile("/proc/" + id + "/cmdline")
		return strings.ReplaceAll(strings.TrimRight(string(data), "\x00"), "\x00", " "), err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ps", "-ww", "-p", id, "-o", "command=").Output()
	return string(out), err
}
