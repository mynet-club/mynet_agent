//go:build !windows

package creds

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func lockCredential(name string) (func(), error) {
	if err := os.MkdirAll(confDir(), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(confDir(), name), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	flags := unix.LOCK_EX
	if name == ".credential.refresh.lock" {
		flags |= unix.LOCK_NB
	}
	if err := unix.Flock(int(f.Fd()), flags); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}
