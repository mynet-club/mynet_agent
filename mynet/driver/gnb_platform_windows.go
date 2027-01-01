//go:build windows

package driver

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/shared/utils"
	"golang.org/x/sys/windows"
)

func gnbExec(name string, args ...string) ([]byte, error) { return execCombined(name, args...) }

// gnbExeName Windows 可执行文件带 .exe。
func gnbExeName() string { return "gnb.exe" }

// gnbPlatformConfKeys Windows 必须 if-drv wintun，否则默认 TAP/DEFAULT 建不出网卡
// （183 实测：进程起了、9016 在听，但 Get-NetAdapter 没有隧道口）。
func gnbPlatformConfKeys() string { return "if-drv wintun\n" }

// gnbDaemonLine Windows：**必须 daemon off** —— daemon on 会让 gnb 起完就退。
// 无 fork，由 spawnDetached 不 Wait 托住。
func gnbDaemonLine() string { return "daemon off\n" }

func (d *GNBDriver) pidAliveOS(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	status, err := windows.WaitForSingleObject(h, 0)
	return err == nil && status == uint32(windows.WAIT_TIMEOUT)
}

// pidKillOS Windows 无信号语义；按 PID taskkill（仍不按名字杀）。
func (d *GNBDriver) pidKillOS(pid int) error {
	_, err := d.Exec("taskkill", "/F", "/PID", strconv.Itoa(pid))
	return err
}

// spawnGnb Windows：gnb 不写 gnb.pid 且前台不退 —— 我们记下 PID 再靠它判活。
func (d *GNBDriver) spawnGnb(bin string) (int, error) {
	args, err := d.utcStartArgs()
	if err != nil {
		return 0, err
	}
	return spawnDetachedPID(bin, args...)
}

// writePidAfterSpawn Windows 上由我们补 gnb.pid。
func (d *GNBDriver) writePidAfterSpawn(pid int) {
	if pid > 0 {
		_ = os.WriteFile(d.ConfDir+"/gnb.pid", []byte(strconv.Itoa(pid)+"\n"), 0o644)
	}
}

// pidKill9OS Windows 的 taskkill /F 本身就是硬杀（无进程组优雅退出的对应物）。
func (d *GNBDriver) pidKill9OS(pid int) error { return d.pidKillOS(pid) }

// lockLifecycle Windows 无 flock；用「O_EXCL 建锁文件 + 内容记持有者 pid」。
//
// ⚠️ 与 unix 的 flock 不同，O_EXCL 锁文件在**持有者被强杀时不会自动消失** —— 所以必须
// 按内容判陈旧（持有者 pid 已死/内容坏就抢过来），否则一次崩溃就永久卡住后续启停。
func (d *GNBDriver) lockLifecycle() (func(), error) {
	return d.lockLifecycleCtx(context.Background())
}

// lockLifecycleCtx 同 lockLifecycle，但锁等待服从调用方预算（截止/取消）。
func (d *GNBDriver) lockLifecycleCtx(ctx context.Context) (func(), error) {
	if d.ConfDir == "" {
		return func() {}, nil
	}
	lockPath := filepath.Join(d.ConfDir, ".gnb-lifecycle.lock")
	deadline := time.Now().Add(lifecycleLockTimeout)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("gnb 生命周期锁: %w", err)
		}
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = fmt.Fprintf(f, "%d", os.Getpid())
			_ = f.Close()
			return func() { _ = os.Remove(lockPath) }, nil
		}
		if b, rerr := os.ReadFile(lockPath); rerr == nil {
			pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
			if pid <= 0 || !d.pidAliveOS(pid) {
				_ = os.Remove(lockPath)
				continue
			}
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("gnb 生命周期锁: %w", ctx.Err())
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("gnb 生命周期锁等待超时（%s）：另一个启停/重载仍在进行", lockPath)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (d *GNBDriver) sameConfdirPidsOS() []int {
	if d.ConfDir == "" {
		return nil
	}
	procs, err := utils.ScanGnbProcs()
	if err != nil {
		return nil
	}
	var ids []int
	for _, p := range procs {
		if p.ConfDir != "" && strings.EqualFold(filepath.Clean(p.ConfDir), filepath.Clean(d.ConfDir)) {
			ids = append(ids, p.PID)
		}
	}
	return ids
}

func (d *GNBDriver) sameConfdirPidsWithESOS(includeES bool) []int {
	return d.sameConfdirPidsOS()
}
