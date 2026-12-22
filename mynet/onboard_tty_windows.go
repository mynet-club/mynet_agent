//go:build windows

package mynet

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/windows"
)

func onboardIsTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(f.Fd()), &mode) == nil
}

func onboardReadSecret(f *os.File, out io.Writer, read func() (string, error)) (string, error) {
	h := windows.Handle(f.Fd())
	var old uint32
	if err := windows.GetConsoleMode(h, &old); err != nil {
		return "", err
	}
	if err := windows.SetConsoleMode(h, old&^windows.ENABLE_ECHO_INPUT); err != nil {
		return "", err
	}
	defer func() { _ = windows.SetConsoleMode(h, old) }()
	line, err := read()
	fmt.Fprintln(out)
	return line, err
}
