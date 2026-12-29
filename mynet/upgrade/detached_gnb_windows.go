package upgrade

import (
	"context"
	"errors"
	"golang.org/x/sys/windows"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unsafe"
)

func managedGNBPath(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	parts := strings.Split(strings.ToLower(rel), string(filepath.Separator))
	return len(parts) == 4 && parts[0] == "generations" && strings.HasPrefix(parts[1], "tx-") && parts[2] == "bin" && parts[3] == "gnb.exe"
}

func detachedGNBActive(root string, verify bool) error {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snap)
	var p windows.ProcessEntry32
	p.Size = uint32(unsafe.Sizeof(p))
	for err = windows.Process32First(snap, &p); err == nil; err = windows.Process32Next(snap, &p) {
		if !strings.EqualFold(windows.UTF16ToString(p.ExeFile[:]), "gnb.exe") {
			continue
		}
		h, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, p.ProcessID)
		if errors.Is(e, windows.ERROR_INVALID_PARAMETER) {
			continue
		}
		if e != nil {
			return e
		}
		buf := make([]uint16, 32768)
		n := uint32(len(buf))
		e = windows.QueryFullProcessImageName(h, 0, &buf[0], &n)
		windows.CloseHandle(h)
		if e != nil {
			return e
		}
		path := windows.UTF16ToString(buf[:n])
		if managedGNBPath(root, path) {
			if verify {
				live, err := fileSHA256Hex(path)
				if err != nil {
					return err
				}
				target, err := fileSHA256Hex(filepath.Join(root, "current", "bin", "gnb.exe"))
				if err != nil {
					return err
				}
				if live != target {
					return errors.New("running GNB does not match active generation")
				}
			}
			return nil
		}
	}
	if err != windows.ERROR_NO_MORE_FILES {
		return err
	}
	return ErrUnitInactiveV2
}

// Standalone Windows GNB is owned by the CLI, not SCM. Keep the old
// generation running until activation, then reload through the selected
// generation. A user stop would clear tunnel intent and routes.
func controlDetachedGNB(action string) error {
	root := defaultManagedRootV2()
	switch action {
	case "is-active":
		return detachedGNBActive(root, false)
	case "stop":
		return nil
	case "start":
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, filepath.Join(root, "current", "bin", "mynet.exe"), "service", "restart", "gnb")
		if err := cmd.Run(); err != nil {
			return err
		}
		return detachedGNBActive(root, true)
	default:
		return errors.New("invalid detached GNB action")
	}
}
