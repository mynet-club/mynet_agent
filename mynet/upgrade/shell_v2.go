package upgrade

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

func isShell(n string) bool { return n == "mynet-desktop" || n == "mynet-tray" }

// ManagedShell is the single native executable the installer owns. A generation
// may also contain the other edition's package after a native merge.
func (r InstallReceiptV2) ManagedShell() string {
	if r.Owner != "native-installer" || r.InstallMode != "native-v2" {
		return ""
	}
	switch r.Edition {
	case "mynet":
		return "mynet-desktop"
	case "mynet-lite":
		return "mynet-tray"
	}
	return ""
}

func onlineShellCandidate(in PlanInputV2, c CandidateV2) bool {
	a := in.Installed["mynet-agent"].Manifest
	return in.InstallMode == "native-v2" && in.Generation != "" && (in.Target.OS == "darwin" || in.Target.OS == "windows") &&
		c.Channel == "beta" && c.Install.MinUpdaterVersion == "1.1.8" && a != nil && slices.Contains(a.Provides["localapi"].Features, "shell_update")
}

// Only these fixed files cross from the signed package store into the OS app.
// No paths, process names or commands are taken from shell identity metadata.
func shellFiles(platform, product string) map[string]string {
	if platform == "windows" {
		return map[string]string{"binary": ""}
	}
	exe := "mynet-desktop"
	if product == "mynet-tray" {
		exe = "MyNet"
	}
	return map[string]string{"binary": "Contents/MacOS/" + exe, "info": "Contents/Info.plist", "icon": "Contents/Resources/AppIcon.icns", "seal": "Contents/_CodeSignature/CodeResources"}
}

func optionalShellFiles(platform, product string) map[string]string {
	if platform != "darwin" {
		return nil
	}
	opts := map[string]string{
		"assets_car": "Contents/Resources/Assets.car",
	}
	if product == "mynet-desktop" {
		opts["xfer_panel"] = "Contents/MacOS/mynet-xfer-panel"
	}
	return opts
}

func shellFile(base, rel string) string {
	if rel == "" {
		return base
	}
	return filepath.Join(base, rel)
}
func materializeShell(dir, dst, platform, product string, r ReleaseV2) error {
	raw, err := os.ReadFile(filepath.Join(dir, "MANIFEST.json"))
	if err != nil {
		return err
	}
	var m PackageManifestV2
	if err = json.Unmarshal(raw, &m); err != nil {
		return err
	}
	required := shellFiles(platform, product)
	optional := optionalShellFiles(platform, product)
	if !isShell(product) || m.Package != product || m.BuildID != r.BuildID || m.Version != r.Version || m.Target.OS != platform || m.Install.MinUpdaterVersion != "1.1.8" || m.Files["meta/shell-identity.json"] == "" {
		return errors.New("not a full signed shell package")
	}
	files := make(map[string]string, len(required)+len(optional))
	for key, rel := range required {
		if m.Files["shell/"+key] == "" {
			return errors.New("not a full signed shell package")
		}
		files[key] = rel
	}
	for manifestPath := range m.Files {
		if manifestPath == "meta/shell-identity.json" {
			continue
		}
		if !strings.HasPrefix(manifestPath, "shell/") {
			return errors.New("not a full signed shell package")
		}
		key := strings.TrimPrefix(manifestPath, "shell/")
		if _, ok := required[key]; ok {
			continue
		}
		if rel, ok := optional[key]; ok {
			files[key] = rel
			continue
		}
		return errors.New("not a full signed shell package")
	}
	for key, rel := range files {
		target := shellFile(dst, rel)
		if err = os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return err
		}
		b, err := os.ReadFile(filepath.Join(dir, "shell", key))
		if err != nil {
			return err
		}
		mode := os.FileMode(0644)
		if key == "binary" || key == "xfer_panel" {
			mode = 0755
		}
		if err = putAtomicV2(target, b, mode); err != nil {
			return err
		}
		sum, err := fileSHA256Hex(target)
		if err != nil || sum != m.Files["shell/"+key] {
			return fmt.Errorf("shell %s checksum mismatch", key)
		}
	}
	return nil
}

type shellSwap struct {
	live, backup, stage, product string
	running                      bool
}

func (s shellSwap) swap() error {
	if err := os.Rename(s.live, s.backup); err != nil {
		return err
	}
	// A Windows rename preserves the SYSTEM-only staging ACL. Write a fresh
	// file beside the destination so standard users inherit Program Files RX.
	if runtime.GOOS == "windows" {
		b, err := os.ReadFile(s.stage)
		if err != nil {
			return err
		}
		if err = putAtomicV2(s.live, b, 0755); err != nil {
			return err
		}
		return os.Remove(s.stage)
	}
	if err := os.Rename(s.stage, s.live); err != nil {
		return err
	}
	if mirror, ok := s.trayMirror(); ok {
		if _, err := os.Lstat(mirror.live); errors.Is(err, os.ErrNotExist) {
			return nil
		} else if err != nil {
			return err
		}
		b, err := os.ReadFile(filepath.Join(s.live, "Contents/MacOS/MyNet"))
		if err != nil {
			return err
		}
		if err = putAtomicV2(mirror.stage, b, 0755); err != nil {
			return err
		}
		return mirror.swap()
	}
	return nil
}
func (s shellSwap) trayMirror() (shellSwap, bool) {
	if runtime.GOOS != "darwin" || s.product != "mynet-tray" || s.live != "/Applications/MyNet.app" {
		return shellSwap{}, false
	}
	return shellSwap{live: "/opt/mynet/bin/mynet_tray", stage: s.stage + ".tray", backup: s.backup + ".tray"}, true
}
func (s shellSwap) undo() error {
	if mirror, ok := s.trayMirror(); ok {
		if err := mirror.undo(); err != nil {
			return err
		}
	}
	if _, err := os.Lstat(s.backup); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if _, err := os.Lstat(s.live); err == nil {
		if err = os.Rename(s.live, s.stage+".failed"); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Rename(s.backup, s.live)
}

func (e ExecutorV2) shellSwapFor(tx TransactionV2, product string) (shellSwap, error) {
	var s shellSwap
	if !isShell(product) || e.Root != defaultManagedRootV2() || e.Target.OS != runtime.GOOS || !strings.HasPrefix(tx.ID, "tx-") || filepath.Base(tx.ID) != tx.ID {
		return s, errors.New("unmanaged shell target")
	}
	receipt, err := LoadInstallReceiptV2(e.Root)
	if err != nil || receipt.ManagedShell() != product {
		return s, errors.New("native shell ownership mismatch")
	}
	live, err := nativeShellPath(product)
	if err != nil {
		return s, err
	}
	base := filepath.Join(e.Root, "shell-transactions", tx.ID)
	ext := filepath.Ext(live)
	return shellSwap{live: live, backup: filepath.Join(base, "previous"+ext), stage: filepath.Join(base, "next"+ext), product: product, running: tx.ShellRunning}, nil
}

func (e ExecutorV2) prepareShell(tx *TransactionV2, old, next GenerationV2, changed []string) (*shellSwap, error) {
	for _, name := range changed {
		if !isShell(name) {
			continue
		}
		if tx.Shell != "" || old.Packages[name].BuildID == "" || next.Packages[name].BuildID == "" {
			return nil, errors.New("invalid shell transition")
		}
		tx.Shell = name
	}
	if tx.Shell == "" {
		return nil, nil
	}
	s, err := e.shellSwapFor(*tx, tx.Shell)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(s.live)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || info.IsDir() != (runtime.GOOS == "darwin") {
		return nil, errors.New("unexpected native shell location")
	}
	if err = os.MkdirAll(filepath.Dir(s.stage), 0700); err != nil {
		return nil, err
	}
	r := next.Packages[tx.Shell]
	dir := ReleaseDirV2(e.Root, tx.Shell, r.BuildID)
	// A first online upgrade replaces an identity-only installer release.
	// Its original bytes are in the preceding transaction's protected backup.
	if _, err = os.Stat(filepath.Join(dir, "shell", "binary")); errors.Is(err, os.ErrNotExist) && next.ID != tx.ID {
		if filepath.Base(old.ID) != old.ID || !strings.HasPrefix(old.ID, "tx-") {
			return nil, errors.New("invalid shell backup generation")
		}
		backup := filepath.Join(e.Root, "shell-transactions", old.ID, "previous"+filepath.Ext(s.live))
		if runtime.GOOS == "darwin" {
			err = copyDirRecursive(backup, s.stage)
		} else {
			b, readErr := os.ReadFile(backup)
			if readErr != nil {
				return nil, readErr
			}
			err = putAtomicV2(s.stage, b, 0755)
		}
	} else {
		err = materializeShell(dir, s.stage, e.Target.OS, tx.Shell, r)
	}
	if err != nil {
		return nil, err
	}
	if runtime.GOOS == "windows" {
		// Bind the executable to the signed identity even when restoring the old installer.
		raw, readErr := os.ReadFile(filepath.Join(dir, "meta", "shell-identity.json"))
		var identity struct {
			Digest string `json:"source_sha256"`
		}
		hash, hashErr := fileSHA256Hex(s.stage)
		if readErr != nil || hashErr != nil || json.Unmarshal(raw, &identity) != nil || identity.Digest != hash {
			return nil, errors.New("shell identity mismatch")
		}
	}
	if err = verifyNativeShell(s.stage, tx.Shell, strings.TrimSuffix(r.Version, "+online.1")); err != nil {
		return nil, err
	}
	s.running, err = shellProcess(s.live, s.product, false, &tx.ShellSession)
	if err == nil && s.running {
		err = preflightShellRestart(tx.ShellSession)
	}
	tx.ShellRunning = s.running
	return &s, err
}

func (e ExecutorV2) restoreShell(tx TransactionV2) error {
	if tx.Shell == "" {
		return nil
	}
	s, err := e.shellSwapFor(tx, tx.Shell)
	if err != nil {
		return err
	}
	if _, err = os.Lstat(s.backup); err == nil {
		if _, err = shellProcess(s.live, s.product, true, &tx.ShellSession); err != nil {
			return err
		}
		if err = s.undo(); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if s.running {
		return launchShell(s.live, s.product, &tx.ShellSession)
	}
	return nil
}
