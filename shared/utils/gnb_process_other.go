//go:build !darwin && !linux && !windows

package utils

import "errors"

func NativeGNBProcesses(bool) ([]GnbProc, error) {
	return nil, errors.New("native process enumeration unavailable")
}
