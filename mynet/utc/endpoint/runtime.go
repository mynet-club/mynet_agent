package endpoint

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

// Run supervises only the utcd child it starts, leaving configuration and materials to utcd.
func Run(ctx context.Context, binary, config string, logf func(string, ...any)) error {
	return RunWithProcess(ctx, binary, config, logf, nil)
}

// RunWithProcess reports each child PID after Start and zero after Wait.
// The observer runs synchronously on the supervisor goroutine. A live child
// does not imply that a lease has been installed or the path is usable.
func RunWithProcess(ctx context.Context, binary, config string, logf func(string, ...any), observe func(int)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if binary == "" || config == "" {
		return errors.New("utcd binary and config must not be empty")
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if _, err := os.Stat(binary); err != nil {
		if resolved := ResolveBinary(filepath.Dir(binary)); resolved != "" {
			binary = resolved
		}
	}
	syncState := NewReconcileState()
	syncCtx, syncCancel := context.WithCancel(ctx)
	syncDone := make(chan struct{})
	go func() {
		defer close(syncDone)
		RunLeaseSyncLoopWithState(syncCtx, config, os.Getenv("MYNET_HOME"), 3*time.Second, syncState, logf)
	}()
	defer func() {
		syncCancel()
		<-syncDone
		// Trigger one immediate fail-open pass on shutdown so GNB falls back
		// to native UDP without waiting for the next poll tick.
		ReconcileAllOnce(config, os.Getenv("MYNET_HOME"), syncState, logf)
	}()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		ensureStateDir(config, logf)
		cmd := exec.CommandContext(ctx, binary, "--config", config)
		cmd.Stdout = os.Stderr
		cmd.Stderr = os.Stderr
		cmd.Cancel = func() error {
			if runtime.GOOS == "windows" {
				return cmd.Process.Kill()
			}
			return cmd.Process.Signal(syscall.SIGTERM)
		}
		cmd.WaitDelay = 10 * time.Second
		if err := cmd.Start(); err != nil {
			logf("utcd start error: %v", err)
		} else {
			if observe != nil {
				observe(cmd.Process.Pid)
			}
			logf("utcd started pid=%d", cmd.Process.Pid)
			err := cmd.Wait()
			if observe != nil {
				observe(0)
			}
			logf("utcd exited pid=%d err=%v", cmd.Process.Pid, err)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		timer := time.NewTimer(2 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// ensureStateDir creates the state_dir declared in utcd.conf before spawning
// utcd. On OpenWrt and similar systems where /var is tmpfs, a reboot wipes
// /var/lib/mynet-utc/utcd and causes utcd to exit with "state_dir does not resolve".
func ensureStateDir(configPath string, logf func(string, ...any)) {
	summary, err := ParseConfig(configPath)
	if err != nil || summary.StateDir == "" {
		return
	}
	if err := os.MkdirAll(summary.StateDir, 0o700); err != nil {
		logf("utcd ensure state_dir error path=%s err=%v", summary.StateDir, err)
	}
}
