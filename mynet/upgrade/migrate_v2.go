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
	"time"
)

// InstallReceiptV2 records installation ownership and mode so planners,
// native installers, and migration tools never overwrite another owner's files.
type InstallReceiptV2 struct {
	Schema             int             `json:"schema"`
	Edition            string          `json:"edition"`
	InstallMode        string          `json:"install_mode"`
	Owner              string          `json:"owner"`
	Target             PackageTargetV2 `json:"target"`
	Generation         string          `json:"generation,omitempty"`
	NativeVersion      string          `json:"native_version,omitempty"`
	MigratedFromLegacy bool            `json:"migrated_from_legacy,omitempty"`
	LegacyBackupDir    string          `json:"legacy_backup_dir,omitempty"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

func LoadInstallReceiptV2(root string) (InstallReceiptV2, error) {
	var r InstallReceiptV2
	b, err := os.ReadFile(filepath.Join(root, "receipt.json"))
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return InstallReceiptV2{}, err
	}
	return r, nil
}

func SaveInstallReceiptV2(root string, r InstallReceiptV2) error {
	if r.Schema == 0 {
		r.Schema = 2
	}
	if r.UpdatedAt.IsZero() {
		r.UpdatedAt = time.Now().UTC()
	}
	return saveJSONV2(filepath.Join(root, "receipt.json"), r)
}

// LegacyLayoutV2 describes an un-migrated flat installation under root.
type LegacyLayoutV2 struct {
	Root        string   `json:"root"`
	IsLegacy    bool     `json:"is_legacy"`
	HasActiveV2 bool     `json:"has_active_v2"`
	LegacyBins  []string `json:"legacy_bins,omitempty"`
	HasConfDir  bool     `json:"has_conf_dir"`
	HasVarDir   bool     `json:"has_var_dir"`
}

func managedProgramNamesV2() []string {
	var out []string
	for _, list := range programsV2 {
		out = append(out, list...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func isV2LauncherScript(data []byte) bool {
	s := string(data)
	return strings.HasPrefix(s, "#!/bin/sh\n") &&
		strings.Contains(s, "MYNET_INSTALL_ROOT=") &&
		strings.Contains(s, "generations/$gen/bin")
}

// DetectLegacyLayoutV2 inspects root read-only and reports whether legacy flat
// executables exist without an active v2 generation.
func DetectLegacyLayoutV2(root string) (LegacyLayoutV2, error) {
	info := LegacyLayoutV2{Root: root}
	if _, err := os.Stat(filepath.Join(root, "active")); err == nil {
		info.HasActiveV2 = true
		return info, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return info, err
	}
	if st, err := os.Stat(filepath.Join(root, "conf")); err == nil && st.IsDir() {
		info.HasConfDir = true
	}
	if st, err := os.Stat(filepath.Join(root, "var")); err == nil && st.IsDir() {
		info.HasVarDir = true
	}
	binDir := filepath.Join(root, "bin")
	for _, prog := range managedProgramNamesV2() {
		name := prog
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		p := filepath.Join(binDir, name)
		st, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return info, err
		}
		if !st.Mode().IsRegular() && st.Mode()&os.ModeSymlink == 0 {
			continue
		}
		if st.Size() < 4096 {
			if data, rerr := os.ReadFile(p); rerr == nil && isV2LauncherScript(data) {
				continue
			}
		}
		info.LegacyBins = append(info.LegacyBins, name)
	}
	info.IsLegacy = len(info.LegacyBins) > 0
	return info, nil
}

type legacyBackupRecord struct {
	TxID      string    `json:"transaction_id"`
	Root      string    `json:"root"`
	BackedUp  []string  `json:"backed_up"`
	CreatedAt time.Time `json:"created_at"`
}

// MigrateFromLegacy transitions a flat installation under e.Root to v2
// generational layout without touching user conf/, var/, keys, or runtime data.
// All packages are verified and staged before any legacy file is moved; if
// activation or health checks fail, every backed-up binary is atomically
// restored and previously running services are restarted.
func (e ExecutorV2) MigrateFromLegacy(files []string, key string) (tx TransactionV2, err error) {
	unlock, err := e.lock()
	if err != nil {
		return tx, err
	}
	defer unlock()
	last, err := e.recoverLocked()
	if err != nil {
		return last, err
	}
	if key != "" && last.Key == key {
		if last.Plan != "migrate-legacy" {
			return last, errors.New("key already used")
		}
		if last.Phase != "COMMITTED" {
			return last, errors.New("migration transaction already failed")
		}
		return last, nil
	}
	layout, err := DetectLegacyLayoutV2(e.Root)
	if err != nil {
		return tx, err
	}
	if layout.HasActiveV2 {
		return tx, errors.New("installation is already using v2 generation layout")
	}
	if len(files) == 0 {
		return tx, errors.New("empty migration package set")
	}

	id := fmt.Sprintf("tx-%x", randomID())
	next := GenerationV2{ID: id, Packages: map[string]ReleaseV2{}}
	tx = TransactionV2{ID: id, Key: key, Plan: "migrate-legacy", Next: next.ID}
	if err = e.record(&tx, "STAGING"); err != nil {
		return tx, err
	}

	// Stage and verify every signed package before touching any legacy executable.
	seen := map[string]bool{}
	var changed []string
	for _, f := range files {
		name, r, serr := e.stage(f, ChangeV2{}, nil, nil)
		if serr != nil {
			tx.Reason = serr.Error()
			_ = e.record(&tx, "FAILED")
			return tx, serr
		}
		if seen[name] {
			serr = errors.New("duplicate package")
			tx.Reason = serr.Error()
			_ = e.record(&tx, "FAILED")
			return tx, serr
		}
		seen[name] = true
		next.Packages[name] = r
		changed = append(changed, name)
	}
	if err = e.validate(next); err != nil {
		tx.Reason = err.Error()
		_ = e.record(&tx, "FAILED")
		return tx, err
	}

	// Inspect which services are currently active before stopping anything.
	if tx.Services, err = e.Runtime.Running(changed); err != nil {
		tx.Reason = err.Error()
		_ = e.record(&tx, "FAILED")
		return tx, err
	}

	backupDir := filepath.Join(e.Root, "legacy-backup", id)
	binDir := filepath.Join(e.Root, "bin")
	moved := make([]string, 0, len(layout.LegacyBins))
	createdLaunchers := false

	rollbackLegacy := func(cause error) error {
		tx.Reason = cause.Error()
		_ = e.record(&tx, "ROLLING_BACK")
		_ = e.Runtime.Stop(tx.Services)
		_ = os.Remove(filepath.Join(e.Root, "active"))
		if createdLaunchers {
			for _, prog := range managedProgramNamesV2() {
				name := prog
				if runtime.GOOS == "windows" {
					name += ".exe"
				}
				p := filepath.Join(binDir, name)
				if data, rerr := os.ReadFile(p); rerr == nil && isV2LauncherScript(data) {
					_ = os.Remove(p)
				}
			}
			// Remove newly bootstrapped mynet-updater only if it was not part of legacy.
			if !slices.Contains(moved, "mynet-updater") && !slices.Contains(moved, "mynet-updater.exe") {
				_ = os.Remove(filepath.Join(binDir, "mynet-updater"))
			}
		}
		var restoreErr error
		for _, name := range moved {
			src := filepath.Join(backupDir, name)
			dst := filepath.Join(binDir, name)
			_ = os.Remove(dst)
			if rerr := os.Rename(src, dst); rerr != nil {
				restoreErr = errors.Join(restoreErr, fmt.Errorf("restore %s: %w", name, rerr))
			}
		}
		if len(tx.Services) > 0 {
			// Best-effort restart of original services using restored legacy binaries.
			if rerr := restartLegacyServices(e.Runtime, tx.Services); rerr != nil {
				restoreErr = errors.Join(restoreErr, rerr)
			}
		}
		_ = e.record(&tx, "ROLLED_BACK")
		return errors.Join(cause, restoreErr)
	}

	if err = e.record(&tx, "PREPARED"); err != nil {
		return tx, err
	}
	if err = e.Runtime.Stop(tx.Services); err != nil {
		return tx, rollbackLegacy(err)
	}

	if len(layout.LegacyBins) > 0 {
		if err = os.MkdirAll(backupDir, 0755); err != nil {
			return tx, rollbackLegacy(err)
		}
		for _, name := range layout.LegacyBins {
			src := filepath.Join(binDir, name)
			dst := filepath.Join(backupDir, name)
			if err = os.Rename(src, dst); err != nil {
				return tx, rollbackLegacy(fmt.Errorf("backup legacy %s: %w", name, err))
			}
			moved = append(moved, name)
		}
		rec := legacyBackupRecord{TxID: id, Root: e.Root, BackedUp: slices.Clone(moved), CreatedAt: time.Now().UTC()}
		if err = saveJSONV2(filepath.Join(backupDir, "restore.json"), rec); err != nil {
			return tx, rollbackLegacy(err)
		}
	}

	if err = e.Runtime.Preflight(next, changed); err != nil {
		createdLaunchers = true
		return tx, rollbackLegacy(err)
	}
	createdLaunchers = true

	if err = saveJSONV2(filepath.Join(e.Root, "generations", next.ID+".json"), next); err != nil {
		return tx, rollbackLegacy(err)
	}
	if err = putAtomicV2(filepath.Join(e.Root, "active"), []byte(next.ID), 0644); err != nil {
		return tx, rollbackLegacy(err)
	}
	if err = e.record(&tx, "ACTIVATED"); err != nil {
		return tx, rollbackLegacy(err)
	}
	if err = e.record(&tx, "HEALTH_CHECKING"); err != nil {
		return tx, rollbackLegacy(err)
	}
	if err = e.Runtime.StartAndCheck(next, tx.Services); err != nil {
		return tx, rollbackLegacy(err)
	}

	// Persist installation receipt reflecting v2 ownership.
	receipt := InstallReceiptV2{
		Schema:             2,
		Edition:            inferEditionFromPackages(next.Packages),
		InstallMode:        "v2-managed",
		Owner:              "mynet-updater",
		Target:             e.Target,
		Generation:         next.ID,
		MigratedFromLegacy: layout.IsLegacy,
		UpdatedAt:          time.Now().UTC(),
	}
	if layout.IsLegacy {
		receipt.LegacyBackupDir = backupDir
	}
	_ = SaveInstallReceiptV2(e.Root, receipt)

	if err = e.record(&tx, "COMMITTED"); err != nil {
		return tx, err
	}
	return tx, nil
}

func inferEditionFromPackages(pkgs map[string]ReleaseV2) string {
	if _, ok := pkgs["mynet-desktop"]; ok {
		return "mynet"
	}
	if _, ok := pkgs["mynet-gui"]; ok {
		return "mynet-lite"
	}
	return "mynet-cli"
}

type legacyStarterV2 interface {
	StartOnly(services []string) error
}

func restartLegacyServices(rt RuntimeV2, services []string) error {
	if s, ok := rt.(legacyStarterV2); ok {
		return s.StartOnly(services)
	}
	return nil
}
