//go:build !windows

package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const (
	// OpenWrtDefaultRootV2 is the self-managed payload root on OpenWrt,
	// separate from native opkg/apk-owned /usr/sbin/{mynet,mynetd} and /etc/init.d/*.
	OpenWrtDefaultRootV2 = "/usr/lib/mynet"

	OpenWrtOwnerOpkg = "opkg"
	OpenWrtOwnerApk  = "apk"

	// OpenWrtMinHeadroomBytes reserves a minimum safety margin on small-flash routers.
	OpenWrtMinHeadroomBytes uint64 = 2 * 1024 * 1024
)

var (
	ErrOpenWrtOwnershipConflictV2 = errors.New("openwrt package ownership conflict")
	ErrOpenWrtInsufficientSpaceV2 = errors.New("openwrt insufficient storage space")
)

// statfsAvailableBytesV2 is injectable for deterministic unit tests.
var statfsAvailableBytesV2 = func(path string) (uint64, error) {
	target := path
	for {
		if _, err := os.Stat(target); err == nil {
			break
		}
		parent := filepath.Dir(target)
		if parent == target {
			break
		}
		target = parent
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(target, &st); err != nil {
		return 0, err
	}
	if st.Bsize <= 0 {
		return 0, fmt.Errorf("invalid statfs block size %d", st.Bsize)
	}
	return st.Bavail * uint64(st.Bsize), nil
}

// IsOpenWrtV2 detects whether the current Linux host is running OpenWrt.
func IsOpenWrtV2() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	if strings.TrimSpace(os.Getenv("MYNET_OPENWRT")) == "1" {
		return true
	}
	_, err := os.Stat("/etc/openwrt_release")
	return err == nil
}

// DetectOpenWrtPackageManagerV2 returns "apk" (OpenWrt 25.12+), "opkg" (23.05/24.10),
// or "standalone-tgz" when neither native package manager is present.
func DetectOpenWrtPackageManagerV2(lookPath func(string) (string, error)) string {
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if _, err := lookPath("apk"); err == nil {
		return OpenWrtOwnerApk
	}
	if _, err := lookPath("opkg"); err == nil {
		return OpenWrtOwnerOpkg
	}
	return OpenWrtOwnerStandaloneTgz
}

// IsOpenWrtNativePackageV2 returns true for packages whose lifecycle is strictly
// owned by opkg/apk rather than MyNet's self-managed generation store.
// LuCI UI updates (luci-app-mynet) always use the native package manager and
// must never restart unrelated tunnel services.
func IsOpenWrtNativePackageV2(pkg string) bool {
	switch strings.ToLower(strings.TrimSpace(pkg)) {
	case "luci-app-mynet", "mynet", "mynet-openwrt":
		return true
	default:
		return false
	}
}

// CheckOpenWrtOwnershipV2 enforces the ownership boundary between native opkg/apk
// installations and standalone-tgz installations so neither silently overwrites
// or uninstalls the other's managed files.
func CheckOpenWrtOwnershipV2(root, targetOwner string) error {
	targetOwner = strings.TrimSpace(targetOwner)
	if targetOwner == "" {
		return errors.New("target openwrt owner is required")
	}
	data, err := os.ReadFile(filepath.Join(root, "receipt.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var receipt InstallReceiptV2
	if err := json.Unmarshal(data, &receipt); err != nil {
		return err
	}
	existing := strings.TrimSpace(receipt.Owner)
	if existing == "" || existing == targetOwner {
		return nil
	}
	isNative := func(o string) bool { return o == OpenWrtOwnerOpkg || o == OpenWrtOwnerApk }
	// Switching between opkg and apk happens during OpenWrt major OS upgrades (24.10 -> 25.12);
	// mixing native package manager with standalone-tgz is forbidden without explicit migration.
	if isNative(existing) && isNative(targetOwner) {
		return nil
	}
	return fmt.Errorf("%w: root %s is owned by %q, refusing %q operation without explicit migration",
		ErrOpenWrtOwnershipConflictV2, root, existing, targetOwner)
}

// NormalizeOpenWrtArchV2 normalizes OpenWrt SDK / opkg / apk architecture strings
// and Go GOARCH values into MyNet's canonical package architecture name.
func NormalizeOpenWrtArchV2(goarch, rawArch string) string {
	s := strings.ToLower(strings.TrimSpace(rawArch))
	if s == "" {
		s = strings.ToLower(strings.TrimSpace(goarch))
	}
	switch {
	case s == "amd64" || s == "x86_64":
		return "amd64"
	case s == "arm64" || strings.HasPrefix(s, "aarch64"):
		return "arm64"
	case s == "mipsle" || s == "mipsel" || strings.HasPrefix(s, "mipsel_"):
		return "mipsel"
	case s == "mips" || strings.HasPrefix(s, "mips_"):
		return "mips"
	case s == "arm" || strings.HasPrefix(s, "arm_") || strings.HasPrefix(s, "armv7"):
		return "arm"
	case s == "386" || s == "i386" || s == "i686":
		return "386"
	case s == "riscv64" || strings.HasPrefix(s, "riscv64_"):
		return "riscv64"
	default:
		return s
	}
}

// OpenWrtSpaceReportV2 captures available vs required space on both tmpfs (staging)
// and persistent overlay (generation storage) filesystems.
type OpenWrtSpaceReportV2 struct {
	TmpDir            string `json:"tmp_dir"`
	TmpAvailBytes     uint64 `json:"tmp_avail_bytes"`
	TmpNeedBytes      uint64 `json:"tmp_need_bytes"`
	OverlayDir        string `json:"overlay_dir"`
	OverlayAvailBytes uint64 `json:"overlay_avail_bytes"`
	OverlayNeedBytes  uint64 `json:"overlay_need_bytes"`
}

// CheckOpenWrtSpaceV2 verifies both tmpfs staging space and overlay persistent space
// before downloading or extracting a package on OpenWrt.
func CheckOpenWrtSpaceV2(tmpDir, overlayDir string, needTmpBytes, needOverlayBytes uint64) (OpenWrtSpaceReportV2, error) {
	if strings.TrimSpace(tmpDir) == "" {
		tmpDir = "/tmp"
	}
	if strings.TrimSpace(overlayDir) == "" {
		overlayDir = OpenWrtDefaultRootV2
	}
	tmpAvail, err := statfsAvailableBytesV2(tmpDir)
	if err != nil {
		return OpenWrtSpaceReportV2{}, fmt.Errorf("check tmpfs space (%s): %w", tmpDir, err)
	}
	ovAvail, err := statfsAvailableBytesV2(overlayDir)
	if err != nil {
		return OpenWrtSpaceReportV2{}, fmt.Errorf("check overlay space (%s): %w", overlayDir, err)
	}
	reqTmp := needTmpBytes + OpenWrtMinHeadroomBytes
	reqOv := needOverlayBytes + OpenWrtMinHeadroomBytes
	rep := OpenWrtSpaceReportV2{
		TmpDir:            tmpDir,
		TmpAvailBytes:     tmpAvail,
		TmpNeedBytes:      reqTmp,
		OverlayDir:        overlayDir,
		OverlayAvailBytes: ovAvail,
		OverlayNeedBytes:  reqOv,
	}
	if tmpAvail < reqTmp {
		return rep, fmt.Errorf("%w: tmpfs %s has %d bytes available, need %d bytes",
			ErrOpenWrtInsufficientSpaceV2, tmpDir, tmpAvail, reqTmp)
	}
	if ovAvail < reqOv {
		return rep, fmt.Errorf("%w: overlay %s has %d bytes available, need %d bytes",
			ErrOpenWrtInsufficientSpaceV2, overlayDir, ovAvail, reqOv)
	}
	return rep, nil
}

// OpenWrtProcdScriptV2 maps a MyNet logical service unit to its OpenWrt procd init script.
func OpenWrtProcdScriptV2(unit string) (string, bool) {
	switch unit {
	case "mynetd":
		return "/etc/init.d/mynetd", true
	case "mynet_gnb":
		return "/etc/init.d/mynet", true
	case "utcd":
		return "/etc/init.d/utcd", true
	case "utc-edge":
		return "/etc/init.d/utc-edge", true
	default:
		return "", false
	}
}

func controlOpenWrtProcdV2(ctx context.Context, action, unit string) error {
	script, ok := OpenWrtProcdScriptV2(unit)
	if !ok {
		return fmt.Errorf("unknown openwrt procd unit %q", unit)
	}
	if _, err := os.Stat(script); err != nil {
		if action == "is-active" || action == "stop" {
			return ErrUnitInactiveV2
		}
		return fmt.Errorf("missing procd script %s: %w", script, err)
	}
	switch action {
	case "is-active":
		if err := exec.CommandContext(ctx, script, "running").Run(); err != nil {
			return ErrUnitInactiveV2
		}
		return nil
	case "start":
		return exec.CommandContext(ctx, script, "start").Run()
	case "stop":
		return stopProcdV2(ctx, script)
	default:
		return fmt.Errorf("unsupported procd action %q", action)
	}
}

// PruneOpenWrtGenerationsV2 removes old generations not listed in keepIDs
// to preserve flash space on small-flash OpenWrt routers.
func PruneOpenWrtGenerationsV2(root string, keepIDs ...string) ([]string, error) {
	keep := map[string]bool{}
	for _, id := range keepIDs {
		id = strings.TrimSpace(id)
		if id != "" {
			keep[id] = true
		}
	}
	genDir := filepath.Join(root, "generations")
	entries, err := os.ReadDir(genDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var removed []string
	for _, ent := range entries {
		if !ent.IsDir() || keep[ent.Name()] {
			continue
		}
		if err := os.RemoveAll(filepath.Join(genDir, ent.Name())); err != nil {
			return removed, err
		}
		removed = append(removed, ent.Name())
	}
	return removed, nil
}

func preflightOpenWrtWriteV2(root string, target PackageTargetV2, downloadBytes, unpackedBytes int64, incomingOwner string) error {
	if !IsOpenWrtV2() && target.OS != "openwrt" {
		return nil
	}
	owner := strings.TrimSpace(incomingOwner)
	if owner == "" {
		owner = strings.TrimSpace(os.Getenv("MYNET_OPENWRT_OWNER"))
	}
	if owner == "" {
		// Installed package managers do not establish ownership of this root.
		receipt, err := LoadInstallReceiptV2(root)
		if err != nil {
			return err
		}
		owner = receipt.Owner
		if owner == "" {
			owner = OpenWrtOwnerStandaloneTgz
		}
	}
	if err := CheckOpenWrtOwnershipV2(root, owner); err != nil {
		return err
	}
	var dl, unp uint64
	if downloadBytes > 0 {
		dl = uint64(downloadBytes)
	}
	if unpackedBytes > 0 {
		unp = uint64(unpackedBytes)
	}
	_, err := CheckOpenWrtSpaceV2("/tmp", root, dl, unp)
	return err
}

func finalizeOpenWrtV2(root string, target PackageTargetV2, keepIDs ...string) {
	if !IsOpenWrtV2() && target.OS != "openwrt" {
		return
	}
	_, _ = PruneOpenWrtGenerationsV2(root, keepIDs...)
}

// procd may acknowledge a stop before the old process releases its TUN.
func stopProcdV2(ctx context.Context, script string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stopErr := exec.CommandContext(ctx, script, "stop").Run()
	for {
		err := exec.CommandContext(ctx, script, "running").Run()
		if ctx.Err() != nil {
			return fmt.Errorf("stop %s: %w", script, ctx.Err())
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 {
			return nil // already inactive is safe during rollback
		}
		if err != nil {
			return fmt.Errorf("check %s after stop: %w", script, err)
		}
		if stopErr != nil {
			return fmt.Errorf("still running after stop: %w", stopErr)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}
