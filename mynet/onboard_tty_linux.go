//go:build linux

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
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}

// onboardReadSecret 关闭终端回显读一行密码，读完恢复原 termios。
// read 由调用方给出（复用同一个 bufio.Reader，避免把已缓冲的下一行丢掉）。
func onboardReadSecret(f *os.File, out io.Writer, read func() (string, error)) (string, error) {
	fd := int(f.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return "", err
	}
	next := *old
	next.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &next); err != nil {
		return "", err
	}
	defer func() { _ = unix.IoctlSetTermios(fd, unix.TCSETS, old) }()
	line, err := read()
	fmt.Fprintln(out)
	return line, err
}
