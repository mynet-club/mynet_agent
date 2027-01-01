//go:build !windows

package utils

func ScanGnbProcs() ([]GnbProc, error) {
	if procs, err := NativeGNBProcesses(false); err == nil {
		return procs, nil
	}
	return scanGnbProcsUnix()
}
