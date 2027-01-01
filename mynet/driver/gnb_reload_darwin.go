//go:build !ios

package driver

import "golang.org/x/sys/unix"

func catchesHUP(pid int) bool {
	kp, e := unix.SysctlKinfoProc("kern.proc.pid", pid)
	return e == nil && kp.Proc.P_sigcatch&1 != 0
}
