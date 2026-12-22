//go:build darwin || freebsd || openbsd

package mynet

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

func onboardIsTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TIOCGETA)
	return err == nil
}

func onboardReadSecret(f *os.File, out io.Writer, read func() (string, error)) (string, error) {
	fd := int(f.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TIOCGETA)
	if err != nil {
		return "", err
	}
	next := *old
	next.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(fd, unix.TIOCSETA, &next); err != nil {
		return "", err
	}
	defer func() { _ = unix.IoctlSetTermios(fd, unix.TIOCSETA, old) }()
	line, err := read()
	fmt.Fprintln(out)
	return line, err
}
