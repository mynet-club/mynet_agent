//go:build windows

package upgrade

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func defaultManagedRootV2() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "MyNet")
}

func platformExecutableNameV2(prog string) string {
	if strings.HasSuffix(strings.ToLower(prog), ".exe") {
		return prog
	}
	return prog + ".exe"
}

func controlV2(action, unit string) error {
	if !slices.Contains(unitsV2, unit) {
		return errors.New("unknown service")
	}
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect Windows SCM: %w", err)
	}
	defer manager.Disconnect()

	service, err := manager.OpenService(unit)
	if err != nil {
		if unit == "mynet_gnb" && errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return controlDetachedGNB(action)
		}
		if action == "is-active" || action == "stop" {
			return ErrUnitInactiveV2
		}
		return fmt.Errorf("open SCM service %s: %w", unit, err)
	}
	defer service.Close()

	status, err := service.Query()
	if err != nil {
		return err
	}
	switch action {
	case "is-active":
		if status.State == svc.Running {
			return nil
		}
		return ErrUnitInactiveV2
	case "stop":
		if status.State == svc.Stopped {
			return nil
		}
		if status.State != svc.StopPending {
			if _, err := service.Control(svc.Stop); err != nil {
				return err
			}
		}
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			st, qerr := service.Query()
			if qerr != nil {
				return qerr
			}
			if st.State == svc.Stopped {
				return nil
			}
			time.Sleep(250 * time.Millisecond)
		}
		return fmt.Errorf("SCM stop timeout for %s", unit)
	case "start":
		if status.State == svc.Running {
			return nil
		}
		if err := service.Start(); err != nil {
			return err
		}
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			st, qerr := service.Query()
			if qerr != nil {
				return qerr
			}
			if st.State == svc.Running {
				return nil
			}
			time.Sleep(250 * time.Millisecond)
		}
		return fmt.Errorf("SCM start timeout for %s", unit)
	default:
		return fmt.Errorf("unsupported Windows SCM action %q", action)
	}
}

func linkOrCopyFileV2(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}
	// Rollback may revisit a generation whose EXE/DLL is still mapped.
	// Reuse the verified hard link or an identical fallback copy.
	if d, err := os.Lstat(dst); err == nil && d.Mode().IsRegular() {
		if s, err := os.Stat(src); err == nil && s.Size() == d.Size() {
			if os.SameFile(s, d) {
				return nil
			}
			if want, err := fileSHA256Hex(src); err == nil {
				if got, err := fileSHA256Hex(dst); err == nil && got == want {
					return nil
				}
			}
		}
	}
	if err := os.Remove(dst); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".win-copy-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, dst)
}

func installEntryV2(root, genID, prog, src string) error {
	exeName := platformExecutableNameV2(prog)
	genBinDir := filepath.Join(root, "generations", genID, "bin")
	if err := linkOrCopyFileV2(src, filepath.Join(genBinDir, exeName)); err != nil {
		return fmt.Errorf("stage generation executable %s: %w", exeName, err)
	}
	if prog == "mynet-updater" {
		return nil
	}
	// Stable Windows launcher shim resolves the single active generation pointer.
	shimPath := filepath.Join(root, "bin", prog+".cmd")
	shim := "@echo off\r\nsetlocal\r\nset \"MYNET_INSTALL_ROOT=" + root + "\"\r\nset /p MYNET_GEN=<\"%MYNET_INSTALL_ROOT%\\active\"\r\nset \"MYNET_PREFIX=%MYNET_INSTALL_ROOT%\"\r\nset \"MYNET_BIN=%MYNET_INSTALL_ROOT%\\bin\\mynet.cmd\"\r\n\"%MYNET_INSTALL_ROOT%\\generations\\%MYNET_GEN%\\bin\\" + exeName + "\" %*\r\n"
	return putAtomicV2(shimPath, []byte(shim), 0755)
}

func replaceUpdaterEntryV2(entry, src string) error {
	srcSum, err := fileSHA256Hex(src)
	if err != nil {
		return err
	}
	if curSum, cerr := fileSHA256Hex(entry); cerr == nil && curSum == srcSum {
		return nil
	}
	if _, serr := os.Stat(entry); serr == nil {
		oldEntry := entry + ".old"
		_ = os.Remove(oldEntry)
		_ = os.Rename(entry, oldEntry)
	}
	return linkOrCopyFileV2(src, entry)
}

func syncUpdaterBinaryV2(root string, g GenerationV2) error {
	rel, ok := g.Packages["mynet-updater"]
	if !ok {
		return nil
	}
	exeName := platformExecutableNameV2("mynet-updater")
	src := filepath.Join(ReleaseDirV2(root, "mynet-updater", rel.BuildID), "bin", exeName)
	if _, err := os.Stat(src); err != nil {
		return err
	}
	return replaceUpdaterEntryV2(filepath.Join(root, "bin", exeName), src)
}

// stageExtraPackageAssetsV2 ensures Windows-specific companion DLLs (such as
// wintun.dll inside the gnb package) are placed alongside the generation's
// executables so DLL search order never mixes files across generations.
func stageExtraPackageAssetsV2(root, genID, pkgName, releaseDir string) error {
	if pkgName != "gnb" {
		return nil
	}
	wintunSrc := filepath.Join(releaseDir, "bin", "wintun.dll")
	if _, err := os.Stat(wintunSrc); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	genBinDir := filepath.Join(root, "generations", genID, "bin")
	return linkOrCopyFileV2(wintunSrc, filepath.Join(genBinDir, "wintun.dll"))
}

// syncActiveLinkV2 maintains an NTFS directory junction <root>\current ->
// <root>\generations\<genID> so Windows SCM can launch <root>\current\bin\mynetd.exe
// directly as a native Windows service executable and follow active/rollback
// generation transitions without mixing binaries or DLLs across generations.
func syncActiveLinkV2(root, genID string) error {
	linkPath := filepath.Join(root, "current")
	if _, err := os.Lstat(linkPath); err == nil {
		if err := os.Remove(linkPath); err != nil {
			return fmt.Errorf("remove previous current junction: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if genID == "" {
		return nil
	}
	target := filepath.Join(root, "generations", genID)
	if err := os.MkdirAll(filepath.Join(target, "bin"), 0755); err != nil {
		return err
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", linkPath, target).CombinedOutput(); err != nil {
		return fmt.Errorf("create Windows current junction (%s -> %s): %w (%s)", linkPath, target, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func queueServiceUpgradePlatformV2(_ context.Context, executable, _ string, req ExecuteRequestV2, args []string) (map[string]string, error) {
	sum := sha256.Sum256([]byte(req.Key))
	unit := fmt.Sprintf("mynet-update-%x", sum[:12])
	cmd := exec.Command(executable, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS,
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	_ = cmd.Process.Release()
	return map[string]string{"phase": "QUEUED", "unit": unit}, nil
}
