//go:build !windows

package upgrade

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"
)

func defaultManagedRootV2() string {
	if runtime.GOOS == "darwin" {
		return "/Library/Application Support/MyNet"
	}
	if IsOpenWrtV2() {
		return OpenWrtDefaultRootV2
	}
	return "/opt/mynet"
}

func platformExecutableNameV2(prog string) string {
	return prog
}

func darwinLaunchdLabelV2(unit string) (string, bool) {
	switch unit {
	case "mynetd":
		return "club.mynet.mynetd", true
	case "mynet_gnb":
		return "club.mynet.gnb", true
	case "utcd":
		return "club.mynet.utcd", true
	case "utc-edge":
		return "club.mynet.utc-edge", true
	default:
		return "", false
	}
}

func controlV2(action, unit string) error {
	if !slices.Contains(unitsV2, unit) {
		return errors.New("unknown service")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	switch runtime.GOOS {
	case "linux":
		if IsOpenWrtV2() {
			return controlOpenWrtProcdV2(ctx, action, unit)
		}
		return exec.CommandContext(ctx, "/usr/bin/systemctl", action, unit+".service").Run()
	case "darwin":
		label, ok := darwinLaunchdLabelV2(unit)
		if !ok {
			return errors.New("unknown darwin launchd service")
		}
		plist := "/Library/LaunchDaemons/" + label + ".plist"
		switch action {
		case "is-active":
			if err := exec.CommandContext(ctx, "/bin/launchctl", "print", "system/"+label).Run(); err != nil {
				return ErrUnitInactiveV2
			}
			return nil
		case "stop":
			// bootout returns non-zero if already unloaded; treat missing job as stopped.
			_ = exec.CommandContext(ctx, "/bin/launchctl", "bootout", "system/"+label).Run()
			return nil
		case "start":
			if _, err := os.Stat(plist); err != nil {
				return fmt.Errorf("missing launchd plist %s: %w", plist, err)
			}
			if err := exec.CommandContext(ctx, "/bin/launchctl", "bootstrap", "system", plist).Run(); err != nil {
				// If already bootstrapped, kickstart it.
				return exec.CommandContext(ctx, "/bin/launchctl", "kickstart", "-k", "system/"+label).Run()
			}
			return nil
		default:
			return fmt.Errorf("unsupported launchd action %q", action)
		}
	default:
		return fmt.Errorf("unsupported unix platform %s", runtime.GOOS)
	}
}

func installEntryV2(root, genID, prog, src string) error {
	bin := filepath.Join(root, "generations", genID, "bin")
	if err := os.MkdirAll(bin, 0755); err != nil {
		return err
	}
	link := filepath.Join(bin, prog)
	if old, err := os.Readlink(link); err != nil || old != src {
		_ = os.Remove(link)
		if err = os.Symlink(src, link); err != nil {
			return err
		}
	}
	entry := filepath.Join(root, "bin", prog)
	if prog == "mynet-updater" {
		return replaceUpdaterEntryV2(entry, src)
	}
	// All launchers resolve exactly one active pointer, including after rollback.
	script := "#!/bin/sh\nset -eu\nexport MYNET_INSTALL_ROOT='" + strings.ReplaceAll(root, "'", "'\\''") + "'\ngen=$(cat \"$MYNET_INSTALL_ROOT/active\")\nbin=\"$MYNET_INSTALL_ROOT/generations/$gen/bin\"\nexport MYNET_PREFIX=\"$MYNET_INSTALL_ROOT\" MYNET_BIN=\"$MYNET_INSTALL_ROOT/bin/mynet\"\nexport PATH=\"$bin:$PATH\"\nexec \"$bin/" + prog + "\" \"$@\"\n"
	existing, err := os.ReadFile(entry)
	if err == nil && string(existing) != script {
		return fmt.Errorf("legacy executable requires migration: %s", entry)
	}
	if errors.Is(err, os.ErrNotExist) {
		return putAtomicV2(entry, []byte(script), 0755)
	}
	return err
}

func replaceUpdaterEntryV2(entry, src string) error {
	srcSum, err := fileSHA256Hex(src)
	if err != nil {
		return err
	}
	if curSum, cerr := fileSHA256Hex(entry); cerr == nil && curSum == srcSum {
		return nil
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return putAtomicV2(entry, data, 0755)
}

func syncUpdaterBinaryV2(root string, g GenerationV2) error {
	rel, ok := g.Packages["mynet-updater"]
	if !ok {
		return nil
	}
	src := filepath.Join(ReleaseDirV2(root, "mynet-updater", rel.BuildID), "bin", "mynet-updater")
	if _, err := os.Stat(src); err != nil {
		return err
	}
	return replaceUpdaterEntryV2(filepath.Join(root, "bin", "mynet-updater"), src)
}

func stageExtraPackageAssetsV2(root, genID, pkgName, releaseDir string) error {
	return nil
}

// syncActiveLinkV2 atomically points <root>/current -> generations/<genID>
// (or removes <root>/current when genID is empty) so native service managers
// and external callers have a stable, active-generation directory path.
func syncActiveLinkV2(root, genID string) error {
	linkPath := filepath.Join(root, "current")
	if genID == "" {
		if err := os.Remove(linkPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	target := filepath.Join("generations", genID)
	tmpLink := filepath.Join(root, fmt.Sprintf(".current-tmp-%d", time.Now().UnixNano()))
	_ = os.Remove(tmpLink)
	if err := os.Symlink(target, tmpLink); err != nil {
		return fmt.Errorf("create current symlink: %w", err)
	}
	if err := os.Rename(tmpLink, linkPath); err != nil {
		_ = os.Remove(tmpLink)
		return fmt.Errorf("swap current symlink: %w", err)
	}
	return nil
}

func queueServiceUpgradePlatformV2(ctx context.Context, executable, action string, req ExecuteRequestV2, args []string) (map[string]string, error) {
	sum := sha256.Sum256([]byte(req.Key))
	unit := fmt.Sprintf("mynet-update-%x", sum[:12])
	switch runtime.GOOS {
	case "linux":
		if IsOpenWrtV2() {
			cmd := exec.Command(executable, args...)
			cmd.Env = os.Environ()
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			_ = cmd.Process.Release()
			return map[string]string{"phase": "QUEUED", "unit": unit}, nil
		}
		argv := []string{"--quiet", "--collect", "--no-block", "--unit=" + unit}
		for _, key := range []string{"MYNET_HOME", "MYNET_APPS_INDEX", "MYNET_INSTALL_ROOT"} {
			if v := os.Getenv(key); v != "" {
				argv = append(argv, "--setenv="+key+"="+v)
			}
		}
		argv = append(argv, executable)
		argv = append(argv, args...)
		tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := exec.CommandContext(tctx, "/usr/bin/systemd-run", argv...).Run(); err != nil {
			return nil, err
		}
		return map[string]string{"phase": "QUEUED", "unit": unit}, nil
	case "darwin":
		stage, err := os.MkdirTemp("", "mynet-upd-"+unit+"-")
		if err != nil {
			return nil, err
		}
		fullArgs := append([]string{executable}, args...)
		plist := filepath.Join(stage, "update.plist")
		if err := os.WriteFile(plist, []byte(applyPlist(stage, fullArgs)), 0600); err != nil {
			_ = os.RemoveAll(stage)
			return nil, err
		}
		if err := runServiceCommand("/bin/launchctl", "bootstrap", "system", plist); err != nil {
			_ = os.RemoveAll(stage)
			return nil, err
		}
		return map[string]string{"phase": "QUEUED", "unit": applyLabel(stage)}, nil
	default:
		return nil, fmt.Errorf("queued service upgrade unsupported on %s", runtime.GOOS)
	}
}
