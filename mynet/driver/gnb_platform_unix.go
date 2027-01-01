//go:build !windows

package driver

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/shared/utils"
	"golang.org/x/sys/unix"
)

// gnbExeName 平台可执行文件名。
func gnbExeName() string { return "gnb" }

// gnbPlatformConfKeys 平台专有 node.conf 键（unix 无）。
func gnbPlatformConfKeys() string { return "" }

// gnbDaemonLine gnb 的 daemon 键。
// Unix：daemon on —— 自己起时 gnb 双 fork、父进程立即 exit(0)，Start() 不阻塞；
// 被 systemd 以 --systemd 拉起时该键被忽略。
func gnbDaemonLine() string { return "daemon on\n" }

// pidAliveOS 进程存在性。Unix 用 kill -0（只探测，不发信号）。
func (d *GNBDriver) pidAliveOS(pid int) bool {
	_, err := d.Exec("kill", "-0", strconv.Itoa(pid))
	return err == nil
}

// pidKillOS 停进程。Unix 发 SIGTERM（gnb 装了 handler）；不按名字杀。
func (d *GNBDriver) pidKillOS(pid int) error {
	_, err := d.Exec("kill", "-TERM", strconv.Itoa(pid))
	return err
}

// spawnGnb 拉起 gnb。Unix：Spawn（等父进程 daemon 化退出），返回 0（pid 由 gnb.pid 记）。
func (d *GNBDriver) spawnGnb(bin string) (int, error) {
	args, err := d.utcStartArgs()
	if err != nil {
		return 0, err
	}
	if err := d.Spawn(bin, args...); err != nil {
		return 0, err
	}
	return 0, nil
}

// writePidAfterSpawn unix 上 gnb 自己写 gnb.pid，无需我们补。
func (d *GNBDriver) writePidAfterSpawn(pid int) {}

// pidKill9OS 不可优雅退出时的硬杀（killUntilDead 的第二段）。
func (d *GNBDriver) pidKill9OS(pid int) error {
	_, err := d.Exec("kill", "-KILL", strconv.Itoa(pid))
	return err
}

// lockLifecycle 取「每 confdir 一把」的跨进程排他锁（flock）。
//
// 用 flock 而不是锁文件存在性：进程被 kill -9 时内核自动释放，不会留下永久死锁。
// 非阻塞轮询 + 截止时间 —— 等不到就报错，绝不硬闯（重叠正是要防的）。
func (d *GNBDriver) lockLifecycle() (func(), error) {
	return d.lockLifecycleCtx(context.Background())
}

// lockLifecycleCtx 同 lockLifecycle，但锁等待服从调用方预算（截止/取消）。
func (d *GNBDriver) lockLifecycleCtx(ctx context.Context) (func(), error) {
	if d.ConfDir == "" {
		return func() {}, nil
	}
	lockPath := filepath.Join(d.ConfDir, ".gnb-lifecycle.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("gnb 生命周期锁: %w", err)
	}
	deadline := time.Now().Add(lifecycleLockTimeout)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	for {
		if err := ctx.Err(); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("gnb 生命周期锁: %w", err)
		}
		if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err == nil {
			return func() {
				_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		if ctx.Err() != nil {
			_ = f.Close()
			return nil, fmt.Errorf("gnb 生命周期锁: %w", ctx.Err())
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("gnb 生命周期锁等待超时（%s）：另一个启停/重载仍在进行", lockPath)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// sameConfdirPidsOS 列出「命令行指向本 ConfDir 的 gnb」进程。
//
// 两段：
//  1. `ps -Ao pid=,args=` —— GNU ps（Linux）与 BSD ps（macOS）都认，一次拿全；
//  2. **失败时回落** `pidof gnb` + `/proc/<pid>/cmdline` —— busybox 的 ps 不认
//     `-A`/`-o`（2026-10-11 在 `.182` 实测：`ps: unrecognized option: A`），
//     而 OpenWrt 上跑的是 busybox。这条回落与 init 的 converge_stale_gnb 是同一判据。
func (d *GNBDriver) sameConfdirPidsOS() []int {
	return d.sameConfdirPidsWithESOS(false)
}

func (d *GNBDriver) sameConfdirPidsWithESOS(includeES bool) []int {
	cands := d.confDirCandidates()
	exes := []string{gnbExeName()}
	if includeES {
		exes = append(exes, "gnb_es")
	}
	if out, err := d.Exec("ps", "-Ao", "pid=,args="); err == nil {
		return parseSameConfdirPidsMulti(string(out), cands, exes...)
	}
	return d.sameConfdirPidsViaProc(exes...)
}

// sameConfdirPidsViaProc pidof + /proc 口径（busybox / 无 GNU ps 的环境）。
func (d *GNBDriver) sameConfdirPidsViaProc(exes ...string) []int {
	if len(exes) == 0 {
		exes = []string{gnbExeName()}
	}
	seen := map[int]bool{}
	var pids []int
	cands := d.confDirCandidates()
	for _, exe := range exes {
		out, err := d.Exec("pidof", exe)
		if err != nil {
			continue
		}
		for _, f := range strings.Fields(string(out)) {
			pid, err := strconv.Atoi(f)
			if err != nil || pid <= 0 || seen[pid] {
				continue
			}
			raw, rerr := d.Exec("cat", fmt.Sprintf("/proc/%d/cmdline", pid))
			if rerr != nil {
				continue
			}
			cmdline := strings.ReplaceAll(string(raw), "\x00", " ")
			for _, cd := range cands {
				if cd != "" && strings.Contains(cmdline, cd) {
					seen[pid] = true
					pids = append(pids, pid)
					break
				}
			}
		}
	}
	return pids
}

// Keep injected executors working for remote/test drivers. The local driver
// answers its two frequent read-only requests without starting utilities.
func gnbExec(name string, args ...string) ([]byte, error) {
	if name == "systemctl" && (runtime.GOOS == "darwin" || platformServiceOwnerFn() != "" && runtime.GOOS == "linux") {
		if _, err := os.Stat("/run/systemd/system"); os.IsNotExist(err) {
			return nil, os.ErrNotExist
		}
	}
	if name == "kill" && len(args) == 2 && args[0] == "-0" {
		pid, err := strconv.Atoi(args[1])
		if err == nil && pid > 0 {
			return nil, unix.Kill(pid, 0)
		}
		return nil, unix.EINVAL
	}
	if name == "ps" && len(args) == 2 && args[0] == "-Ao" && args[1] == "pid=,args=" {
		if procs, err := utils.NativeGNBProcesses(true); err == nil {
			var out strings.Builder
			for _, p := range procs {
				if strings.ContainsAny(p.RawCmd, "\r\n") {
					continue
				}
				_, rest, _ := strings.Cut(p.RawCmd, " ")
				fmt.Fprintf(&out, "%d %s %s\n", p.PID, filepath.Base(p.Exe), rest)
			}
			return []byte(out.String()), nil
		}
	}
	return execCombined(name, args...)
}
