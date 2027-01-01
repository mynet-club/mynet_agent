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
		raw, err := unix.SysctlRaw("kern.procargs2", pid)
		if err != nil {
			return nil, err
		}
		args, err := darwinArgs(raw)
		if err != nil {
			return nil, err
		}
		exe, dir, systemd, index := parseGnbArgs(args)
		found = append(found, GnbProc{PID: pid, Exe: exe, ConfDir: dir, Systemd: systemd, Index: index, RawCmd: strings.Join(args, " ")})
	}
	return found, nil
}
