package utils

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// /proc is also available on OpenWrt builds without procps.
func NativeGNBProcesses(includeES bool) ([]GnbProc, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var found []GnbProc
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if p, err := nativeGNBProc(pid, includeES); err == nil {
			found = append(found, p)
		}
	}
	return found, nil
}

func NativeGNBProcess(pid int) (GnbProc, error) { return nativeGNBProc(pid, false) }
func nativeGNBProc(pid int, includeES bool) (GnbProc, error) {
	dir := filepath.Join("/proc", strconv.Itoa(pid))
	comm, err := os.ReadFile(filepath.Join(dir, "comm"))
	if err != nil {
		return GnbProc{}, os.ErrNotExist
	}
	name := strings.TrimSpace(string(comm))
	if name != "gnb" && !(includeES && name == "gnb_es") {
		return GnbProc{}, os.ErrNotExist
	}
	b, err := os.ReadFile(filepath.Join(dir, "cmdline"))
	if err != nil || len(b) == 0 {
		return GnbProc{}, os.ErrNotExist
	}
	args := strings.Split(strings.TrimSuffix(string(b), "\x00"), "\x00")
	exe, conf, systemd, index := parseGnbArgs(args)
	if link, err := os.Readlink(filepath.Join(dir, "exe")); err == nil {
		exe = link
	}
	if filepath.Base(exe) != name {
		return GnbProc{}, os.ErrNotExist
	}
	return GnbProc{PID: pid, Exe: exe, ConfDir: conf, Systemd: systemd, Index: index, RawCmd: strings.Join(args, " ")}, nil
}
