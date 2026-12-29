package upgrade

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func nativeShellPath(product string) (string, error) {
	if product == "mynet-tray" {
		return "/Applications/MyNet.app", nil
	}
	return "/Applications/MyNet Desktop.app", nil
}
func verifyNativeShell(path, product, version string) error {
	id := "club.mynet.desktop"
	if product == "mynet-tray" {
		id = "club.mynet.tray"
	}
	req := fmt.Sprintf(`anchor apple generic and identifier "%s" and certificate leaf[subject.OU] = "GZ4LT9W9H9"`, id)
	if out, err := exec.Command("/usr/bin/codesign", "--verify", "--deep", "--strict", "-R="+req, path).CombinedOutput(); err != nil {
		return fmt.Errorf("shell signature: %w %s", err, out)
	}
	b, err := exec.Command("/usr/libexec/PlistBuddy", "-c", "Print CFBundleShortVersionString", filepath.Join(path, "Contents", "Info.plist")).Output()
	if err != nil || strings.TrimSpace(string(b)) != version {
		return errors.New("shell bundle version mismatch")
	}
	return nil
}
func consoleUID() (string, error) {
	info, err := os.Stat("/dev/console")
	if err != nil {
		return "", err
	}
	uid := info.Sys().(*syscall.Stat_t).Uid
	if uid < 501 {
		return "", errors.New("interactive desktop user required")
	}
	return strconv.Itoa(int(uid)), nil
}
func shellProcess(path, product string, stop bool, expected *uint32) (bool, error) {
	exe := shellFile(path, shellFiles("darwin", product)["binary"])
	out, err := exec.Command("/bin/ps", "-axww", "-o", "uid=,pid=,comm=").Output()
	if err != nil {
		return false, err
	}
	found := false
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		cmd := strings.Join(f[2:], " ")
		if cmd != exe && !(product == "mynet-tray" && cmd == "/opt/mynet/bin/mynet_tray") {
			continue
		}
		uid, err := consoleUID()
		if err != nil || f[0] != uid {
			return false, errors.New("shell is in another user session")
		}
		pid, err := strconv.Atoi(f[1])
		if err != nil || pid <= 1 {
			return false, errors.New("invalid application pid")
		}
		found = true
		if stop {
			if err = syscall.Kill(pid, syscall.SIGTERM); err != nil && err != syscall.ESRCH {
				return true, err
			}
			deadline := time.Now().Add(10 * time.Second)
			for syscall.Kill(pid, 0) != syscall.ESRCH {
				if time.Now().After(deadline) {
					return true, errors.New("application did not exit")
				}
				time.Sleep(100 * time.Millisecond)
			}
		}
	}
	return found, nil
}
func launchShell(path, product string, expected *uint32) error {
	if up, err := shellProcess(path, product, false, expected); err != nil || up {
		return err
	}
	uid, err := consoleUID()
	if err != nil {
		return err
	}
	if err = exec.Command("/bin/launchctl", "asuser", uid, "/usr/bin/sudo", "-n", "-u", "#"+uid, "/usr/bin/open", "-a", path).Run(); err != nil {
		return fmt.Errorf("relaunch shell: %w", err)
	}
	for i := 0; i < 40; i++ {
		time.Sleep(250 * time.Millisecond)
		if up, _ := shellProcess(path, product, false, expected); up {
			time.Sleep(time.Second)
			if ok, _ := shellProcess(path, product, false, expected); ok {
				return nil
			}
		}
	}
	return errors.New("application failed to restart")
}

func preflightShellRestart(uint32) error { return nil }
