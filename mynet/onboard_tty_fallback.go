//go:build !linux && !darwin && !freebsd && !openbsd && !windows

package mynet

import (
	"io"
	"os"
)

func onboardIsTerminal(f *os.File) bool { return false }

func onboardReadSecret(f *os.File, out io.Writer, read func() (string, error)) (string, error) {
	return read()
}
