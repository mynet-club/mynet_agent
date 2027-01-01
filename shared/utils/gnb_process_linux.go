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
		dir := filepath.Join("/proc", e.Name())
		comm, err := os.ReadFile(filepath.Join(dir, "comm"))
		if err != nil {
			continue
		}
		name := strings.TrimSpace(string(comm))
		if name != "gnb" && !(includeES && name == "gnb_es") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, "cmdline"))
		if err != nil || len(b) == 0 {
			continue
		}
		args := strings.Split(strings.TrimSuffix(string(b), "\x00"), "\x00")
		exe, conf, systemd, index := parseGnbArgs(args)
		if link, err := os.Readlink(filepath.Join(dir, "exe")); err == nil {
			exe = link
		}
		if filepath.Base(exe) != name {
			continue
		}
		found = append(found, GnbProc{PID: pid, Exe: exe, ConfDir: conf, Systemd: systemd, Index: index, RawCmd: strings.Join(args, " ")})
	}
	return found, nil
}
