package utils

import (
	"errors"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Only request command lines for gnb.exe. No remote memory reads or debug privileges.
func ScanGnbProcs() ([]GnbProc, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	var procs []GnbProc
	for err = windows.Process32First(snap, &entry); err == nil; err = windows.Process32Next(snap, &entry) {
		if !strings.EqualFold(windows.UTF16ToString(entry.ExeFile[:]), "gnb.exe") {
			continue
		}
		cmd, err := ProcessCommandLine(entry.ProcessID)
		if err != nil {
			continue
		} // exited or inaccessible
		if p, ok := windowsGnbProc(int(entry.ProcessID), cmd); ok {
			procs = append(procs, p)
		}
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil, err
	}
	return procs, nil
}

// ProcessCommandLine reads a single process command line with limited query rights.
func ProcessCommandLine(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	// ProcessCommandLineInformation returns a UNICODE_STRING and its UTF-16 data.
	buf := make([]uint64, 8196)
	var n uint32
	if err := windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, unsafe.Pointer(&buf[0]), uint32(len(buf)*8), &n); err != nil {
		return "", err
	}
	return (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0])).String(), nil
}

func windowsGnbProc(pid int, cmd string) (GnbProc, bool) {
	args, err := windows.DecomposeCommandLine(cmd)
	if err != nil || len(args) == 0 || !strings.EqualFold(filepath.Base(args[0]), "gnb.exe") {
		return GnbProc{}, false
	}
	exe, conf, systemd, index := parseGnbArgs(args)
	return GnbProc{PID: pid, Exe: exe, ConfDir: conf, Systemd: systemd, Index: index, RawCmd: cmd}, true
}
