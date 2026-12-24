package creds

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func lockCredential(name string) (func(), error) {
	if err := os.MkdirAll(confDir(), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(confDir(), name), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	flags := uint32(windows.LOCKFILE_EXCLUSIVE_LOCK)
	if name == ".credential.refresh.lock" {
		flags |= windows.LOCKFILE_FAIL_IMMEDIATELY
	}
	if err := windows.LockFileEx(windows.Handle(f.Fd()), flags, 0, 1, 0, &windows.Overlapped{}); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}
