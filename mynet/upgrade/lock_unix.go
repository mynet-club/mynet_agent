//go:build !windows

package upgrade

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func LockUpdates(state string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(state, "upgrade.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}
