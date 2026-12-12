package upgrade

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func LockUpdates(state string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(state, "upgrade.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{}); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}
