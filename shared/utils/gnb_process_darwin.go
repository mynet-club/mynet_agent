package utils

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"

	"golang.org/x/sys/unix"
)

// kern.procargs2 has an executable path, padding, argc arguments, then
// environment data. Never include the environment in the process record.
func darwinArgs(raw []byte) ([]string, error) {
	if len(raw) < 4 {
		return nil, fmt.Errorf("missing argc")
	}
	argc := binary.NativeEndian.Uint32(raw)
	_, raw, ok := bytes.Cut(raw[4:], []byte{0})
	if !ok || argc == 0 {
		return nil, fmt.Errorf("invalid procargs")
	}
	raw = bytes.TrimLeft(raw, "\x00")
	var args []string
	for ; argc > 0; argc-- {
		arg, rest, ok := bytes.Cut(raw, []byte{0})
		if !ok {
			return nil, fmt.Errorf("short procargs")
		}
		args = append(args, string(arg))
		raw = rest
	}
	return args, nil
}

func NativeGNBProcesses(includeES bool) ([]GnbProc, error) {
	list, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, err
	}
	var found []GnbProc
	for _, kp := range list {
		name := unix.ByteSliceToString(kp.Proc.P_comm[:])
		if name != "gnb" && !(includeES && name == "gnb_es") {
			continue
		}
		pid := int(kp.Proc.P_pid)
		p, err := nativeGNBProc(pid)
		if err != nil {
			return nil, err
		}
		found = append(found, p)
	}
	return found, nil
}

// NativeGNBProcess checks one owner without querying unrelated users' argv.
func NativeGNBProcess(pid int) (GnbProc, error) {
	kp, e := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if e != nil {
		return GnbProc{}, e
	}
	if unix.ByteSliceToString(kp.Proc.P_comm[:]) != "gnb" {
		return GnbProc{}, fmt.Errorf("pid %d is not gnb", pid)
	}
	return nativeGNBProc(pid)
}
func nativeGNBProc(pid int) (GnbProc, error) {
	raw, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return GnbProc{}, err
	}
	args, err := darwinArgs(raw)
	if err != nil {
		return GnbProc{}, err
	}
	exe, dir, systemd, index := parseGnbArgs(args)
	return GnbProc{PID: pid, Exe: exe, ConfDir: dir, Systemd: systemd, Index: index, RawCmd: strings.Join(args, " ")}, nil
}
