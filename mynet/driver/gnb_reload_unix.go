//go:build (linux && !android) || (darwin && !ios)

package driver

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/driver/gnbmap"

	"github.com/mynet-club/mynet_agent/shared/utils"
	"golang.org/x/sys/unix"
)

func sameReloadFile(a, b string) bool {
	x, e := os.Stat(a)
	y, f := os.Stat(b)
	return e == nil && f == nil && os.SameFile(x, y)
}

func (d *GNBDriver) reloadPID() (int, error) {
	var err error
	var owner int
	if d.systemdManages() {
		out, e := d.Exec("systemctl", "show", "-p", "MainPID", "--value", d.ServiceUnit)
		if e != nil {
			return 0, e
		}
		owner, err = strconv.Atoi(strings.TrimSpace(string(out)))
	} else {
		owner, err = d.readPidFile()
	}
	if err != nil || owner <= 1 {
		return 0, fmt.Errorf("gnb reload: cannot confirm process ownership")
	}
	p, err := utils.NativeGNBProcess(owner)
	if err != nil {
		return 0, err
	}
	if p.Index || p.PID != owner || !sameReloadFile(p.ConfDir, d.ConfDir) {
		return 0, fmt.Errorf("gnb reload: configuration owner mismatch")
	}
	if sameReloadFile(p.Exe, d.gnbBinary()) && catchesHUP(owner) {
		return owner, nil
	}
	return 0, nil
}

func (d *GNBDriver) runningMap(path string) bool {
	fi, e := os.Lstat(path)
	if e != nil || !fi.Mode().IsRegular() || d.NodeID <= 0 {
		return false
	}
	ok, _ := gnbmap.RunningCore(path, uint64(d.NodeID))
	return ok
}

func (d *GNBDriver) canSignalReload() bool {
	if platformServiceOwnerFn() != "" || !d.runningMap(filepath.Join(d.ConfDir, "gnb.map")) {
		return false
	}
	managed, e := d.utcManaged()
	if managed || e != nil {
		return false
	}
	pid, e := d.reloadPID()
	return e == nil && pid > 1
}

// Only fall back before delivery. A late HUP must never race a second restart.
func (d *GNBDriver) signalReload() (bool, error) {
	path := filepath.Join(d.ConfDir, "gnb.map")
	if !d.runningMap(path) {
		return false, nil
	}
	old, err := os.Open(path)
	if err != nil {
		return true, err
	}
	defer old.Close()
	before, err := old.Stat()
	if err != nil {
		return true, err
	}
	pid, err := d.reloadPID()
	if err != nil {
		return true, err
	}
	if pid == 0 {
		return false, nil
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return true, err
	}
	defer proc.Release()
	if !catchesHUP(pid) {
		return true, fmt.Errorf("gnb reload: handler unavailable")
	}
	if err = proc.Signal(unix.SIGHUP); err != nil {
		return true, err
	}
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); {
		time.Sleep(100 * time.Millisecond)
		if err = proc.Signal(unix.Signal(0)); err != nil {
			return true, err
		}
		after, e := os.Lstat(path)
		if e == nil && !os.SameFile(before, after) && d.runningMap(path) && catchesHUP(pid) {
			current, e := d.reloadPID()
			if e != nil {
				return true, e
			}
			if current == pid {
				return true, nil
			}
			return true, fmt.Errorf("gnb reload: process changed")
		}
	}
	return true, fmt.Errorf("gnb reload: timed out waiting for new running map (pid %d)", pid)
}
