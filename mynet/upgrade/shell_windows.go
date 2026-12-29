package upgrade

import (
	"debug/pe"
	"errors"
	"fmt"
	"github.com/mynet-club/mynet_agent/internal/interactive"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"
)

func nativeShellPath(product string) (string, error) {
	root := filepath.Join(os.Getenv("ProgramFiles"), "MyNet")
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `Software\MyNet`, registry.QUERY_VALUE); err == nil {
		defer k.Close()
		if v, _, e := k.GetStringValue("InstallDir"); e == nil && !strings.EqualFold(filepath.Clean(v), root) {
			return "", errors.New("nonstandard application directory")
		}
	}
	if !filepath.IsAbs(root) {
		return "", errors.New("missing Program Files")
	}
	exe := "mynet-desktop.exe"
	if product == "mynet-tray" {
		exe = "mynet_tray.exe"
	}
	return filepath.Join(root, "bin", exe), nil
}
func verifyNativeShell(path, product, version string) error {
	f, err := pe.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if f.Machine != pe.IMAGE_FILE_MACHINE_AMD64 || f.Characteristics&pe.IMAGE_FILE_DLL != 0 {
		return errors.New("invalid native executable")
	}
	return nil
}

func checkSession(id uint32) error {
	active, err := interactive.Active()
	if err != nil {
		return err
	}
	if active != id {
		return errors.New("shell session changed")
	}
	return nil
}
func shellProcess(path, product string, stop bool, expected *uint32) (bool, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(snap)
	var p windows.ProcessEntry32
	p.Size = uint32(unsafe.Sizeof(p))
	found := false
	for err = windows.Process32First(snap, &p); err == nil; err = windows.Process32Next(snap, &p) {
		if !strings.EqualFold(windows.UTF16ToString(p.ExeFile[:]), filepath.Base(path)) {
			continue
		}
		rights := uint32(windows.PROCESS_QUERY_LIMITED_INFORMATION | windows.SYNCHRONIZE)
		if stop {
			rights |= windows.PROCESS_TERMINATE
		}
		h, e := windows.OpenProcess(rights, false, p.ProcessID)
		if e != nil {
			return false, e
		}
		defer windows.CloseHandle(h)
		buf := make([]uint16, 32768)
		n := uint32(len(buf))
		if e = windows.QueryFullProcessImageName(h, 0, &buf[0], &n); e != nil {
			return false, e
		}
		if !strings.EqualFold(windows.UTF16ToString(buf[:n]), path) {
			continue
		}
		var session uint32
		if e = windows.ProcessIdToSessionId(p.ProcessID, &session); e != nil || (*expected != 0 && session != *expected) || (stop && *expected == 0) {
			return false, errors.New("shell in another session")
		}
		if e = checkSession(session); e != nil {
			return false, e
		}
		*expected = session
		found = true
		if stop {
			if e = windows.TerminateProcess(h, 0); e != nil {
				return false, e
			}
			if state, e := windows.WaitForSingleObject(h, 10000); e != nil || state != windows.WAIT_OBJECT_0 {
				return false, errors.New("shell did not exit")
			}
		}
	}
	if err != windows.ERROR_NO_MORE_FILES {
		return false, err
	}
	return found, nil
}
func launchShell(path, product string, expected *uint32) error {
	if up, err := shellProcess(path, product, false, expected); err != nil || up {
		return err
	}
	if err := checkSession(*expected); err != nil {
		return err
	}
	var token windows.Token
	if err := windows.WTSQueryUserToken(*expected, &token); err != nil {
		return err
	}
	defer token.Close()
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, token, false); err != nil {
		return err
	}
	defer windows.DestroyEnvironmentBlock(env)
	ptr := windows.StringToUTF16Ptr
	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Desktop = ptr(`winsta0\default`)
	var pi windows.ProcessInformation
	flags := uint32(windows.CREATE_UNICODE_ENVIRONMENT)
	// Early online tray packages used the console subsystem.
	if product == "mynet-tray" {
		flags |= windows.CREATE_NO_WINDOW
	}
	if err := windows.CreateProcessAsUser(token, ptr(path), ptr(`"`+path+`"`), nil, nil, false, flags, env, ptr(filepath.Dir(path)), &si, &pi); err != nil {
		return err
	}
	defer windows.CloseHandle(pi.Process)
	defer windows.CloseHandle(pi.Thread)
	time.Sleep(2 * time.Second)
	if up, _ := shellProcess(path, product, false, expected); !up {
		return errors.New("application failed to restart")
	}
	return nil
}

// An elevated administrator can terminate the shell without being able to
// relaunch it. Check the same session token before stopping any services.
func preflightShellRestart(session uint32) error {
	var token windows.Token
	if err := windows.WTSQueryUserToken(session, &token); err != nil {
		return fmt.Errorf("cannot restart the running application in session %d, close it before installing or use the local update center: %w", session, err)
	}
	return token.Close()
}
