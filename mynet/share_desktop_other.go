//go:build !windows

package mynet

import (
	"os"
	"os/exec"
)

func windowsDesktop() (shareDesktopUser, error)           { return shareDesktopUser{}, os.ErrInvalid }
func prepareDesktopCommand(cmd *exec.Cmd) (func(), error) { return func() {}, nil }
