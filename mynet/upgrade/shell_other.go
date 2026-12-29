//go:build !darwin && !windows

package upgrade

import "errors"

var errNoShell = errors.New("platform has no managed desktop")

func nativeShellPath(string) (string, error)                   { return "", errNoShell }
func verifyNativeShell(string, string, string) error           { return errNoShell }
func shellProcess(string, string, bool, *uint32) (bool, error) { return false, errNoShell }
func launchShell(string, string, *uint32) error                { return errNoShell }

func preflightShellRestart(uint32) error { return nil }
