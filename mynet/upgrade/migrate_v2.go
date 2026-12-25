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
	NativeVersion      string          `json:"native_version,omitempty"`    // Last applied native installer, unchanged by online upgrades.
	EffectiveVersion   string          `json:"effective_version,omitempty"` // Active mynet-agent version. Prefer for display over NativeVersion.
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

type legacyFileEntry struct {
	Name   string      `json:"name"`
	SHA256 string      `json:"sha256"`
	Mode   os.FileMode `json:"mode"`
}

type legacyBackupRecord struct {
	TxID      string            `json:"transaction_id"`
	Root      string            `json:"root"`
	Planned   []legacyFileEntry `json:"planned"`
	CreatedAt time.Time         `json:"created_at"`
}

// MigrateFromLegacy transitions a flat installation under e.Root to v2
// generational layout without touching user conf/, var/, keys, or runtime data.
// All packages are verified and staged and the durable restore manifest is
// persisted BEFORE any legacy file is moved; if activation, health checks,
// receipt persistence, or process execution is interrupted at any point,
// recovery idempotently restores every backed-up binary and verifies digests.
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
	var migSize int64
	for _, f := range files {
		if st, serr := os.Stat(f); serr == nil {
			migSize += st.Size()
		}
	}
	owner := "mynet-updater"
	if e.Target.OS == "openwrt" {
		owner = OpenWrtOwnerStandaloneTgz
	}
	if err = preflightOpenWrtWriteV2(e.Root, e.Target, migSize, migSize*2, owner); err != nil {
		return tx, err
	}

	id := fmt.Sprintf("tx-%x", randomID())
	next := GenerationV2{ID: id, Packages: map[string]ReleaseV2{}}
	tx = TransactionV2{ID: id, Key: key, Plan: "migrate-legacy", Next: next.ID}
	if err = e.record(&tx, "STAGING"); err != nil {
		return tx, err
	}

	defer func() {
		if err != nil {
			tx.Reason = err.Error()
			if tx.Phase == "PREPARED" || tx.Phase == "ACTIVATED" || tx.Phase == "HEALTH_CHECKING" || tx.Phase == "ROLLING_BACK" {
				err = errors.Join(err, e.restore(&tx))
			} else if tx.Phase != "COMMITTED" {
				err = errors.Join(err, e.record(&tx, "FAILED"))
			}
		}
	}()

	// Stage and verify every signed package before touching any legacy executable.
	seen := map[string]bool{}
	var changed []string
	for _, f := range files {
		name, r, serr := e.stage(f, ChangeV2{}, nil, nil)
		if serr != nil {
			return tx, serr
		}
		if seen[name] {
			return tx, errors.New("duplicate package")
		}
		seen[name] = true
		next.Packages[name] = r
		changed = append(changed, name)
	}
	if err = e.validate(next); err != nil {
		return tx, err
	}

	// Inspect which services are currently active before stopping anything.
	if tx.Services, err = e.Runtime.Running(changed); err != nil {
		return tx, err
	}

	backupDir := filepath.Join(e.Root, "legacy-backup", id)
	binDir := filepath.Join(e.Root, "bin")

	// Persist migration intent and legacy file digests BEFORE moving any file
	// so crash recovery at any subsequent point is deterministic and idempotent.
	if len(layout.LegacyBins) > 0 {
		planned := make([]legacyFileEntry, 0, len(layout.LegacyBins))
		for _, name := range layout.LegacyBins {
			src := filepath.Join(binDir, name)
			st, serr := os.Stat(src)
			if serr != nil {
				return tx, fmt.Errorf("stat legacy %s: %w", name, serr)
			}
			sum, herr := fileSHA256Hex(src)
			if herr != nil {
				return tx, fmt.Errorf("hash legacy %s: %w", name, herr)
			}
			mode := st.Mode().Perm()
			if mode == 0 {
				mode = 0755
			}
			planned = append(planned, legacyFileEntry{Name: name, SHA256: sum, Mode: mode})
		}
		if err = os.MkdirAll(backupDir, 0755); err != nil {
			return tx, err
		}
		rec := legacyBackupRecord{TxID: id, Root: e.Root, Planned: planned, CreatedAt: time.Now().UTC()}
		if err = saveJSONV2(filepath.Join(backupDir, "restore.json"), rec); err != nil {
			return tx, err
		}
	}

	if err = e.record(&tx, "PREPARED"); err != nil {
		return tx, err
	}
	if err = e.Runtime.Stop(tx.Services); err != nil {
		return tx, err
	}

	for _, name := range layout.LegacyBins {
		src := filepath.Join(binDir, name)
		dst := filepath.Join(backupDir, name)
		if err = os.Rename(src, dst); err != nil {
			return tx, fmt.Errorf("backup legacy %s: %w", name, err)
		}
		if e.moveHook != nil {
			e.moveHook(name)
		}
	}

	if err = e.Runtime.Preflight(next, changed); err != nil {
		return tx, err
	}
	if err = saveJSONV2(filepath.Join(e.Root, "generations", next.ID+".json"), next); err != nil {
		return tx, err
	}
	if err = e.activateGeneration(next); err != nil {
		return tx, err
	}
	if err = e.record(&tx, "ACTIVATED"); err != nil {
		return tx, err
	}
	if err = e.record(&tx, "HEALTH_CHECKING"); err != nil {
		return tx, err
	}
	if err = e.Runtime.StartAndCheck(next, tx.Services); err != nil {
		return tx, err
	}

	// Persist installation receipt reflecting v2 ownership; failure must roll back.
	receipt := InstallReceiptV2{
		Schema:             2,
		Edition:            inferEditionFromPackages(next.Packages),
		InstallMode:        "v2-managed",
		Owner:              owner,
		Target:             e.Target,
		Generation:         next.ID,
		EffectiveVersion:   next.Packages["mynet-agent"].Version,
		MigratedFromLegacy: layout.IsLegacy,
		UpdatedAt:          time.Now().UTC(),
	}
	if layout.IsLegacy {
		receipt.LegacyBackupDir = backupDir
	}
	if err = SaveInstallReceiptV2(e.Root, receipt); err != nil {
		return tx, fmt.Errorf("save install receipt: %w", err)
	}
	if e.checkpoint != nil {
		e.checkpoint("BEFORE_COMMIT")
	}

	if err = e.record(&tx, "COMMITTED"); err != nil {
		return tx, err
	}
	return tx, nil
}

// restoreLegacyMigration idempotently restores legacy flat binaries recorded in
// legacy-backup/<tx.ID>/restore.json. Backup files are copied atomically rather
// than destructively moved so that even an interrupted rollback can be retried
// safely on the next recovery pass. mynet-updater itself is preserved so the
// recovery tool remains executable across retries.
func (e ExecutorV2) restoreLegacyMigration(tx *TransactionV2) error {
	if tx == nil || tx.ID == "" {
		return nil
	}
	// Remove any receipt written for the aborted migration generation.
	if receipt, rerr := LoadInstallReceiptV2(e.Root); rerr == nil && receipt.Generation != "" && receipt.Generation == tx.Next {
		if rmErr := os.Remove(filepath.Join(e.Root, "receipt.json")); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return fmt.Errorf("remove aborted receipt: %w", rmErr)
		}
	}

	backupDir := filepath.Join(e.Root, "legacy-backup", tx.ID)
	restorePath := filepath.Join(backupDir, "restore.json")
	raw, err := os.ReadFile(restorePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read legacy restore manifest: %w", err)
	}
	var rec legacyBackupRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return fmt.Errorf("parse legacy restore manifest: %w", err)
	}
	binDir := filepath.Join(e.Root, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		return err
	}
	// Remove generated v2 launcher scripts without touching mynet-updater itself.
	for _, prog := range managedProgramNamesV2() {
		if prog == "mynet-updater" {
			continue
		}
		name := platformExecutableNameV2(prog)
		p := filepath.Join(binDir, name)
		if data, rerr := os.ReadFile(p); rerr == nil && isV2LauncherScript(data) {
			if rmErr := os.Remove(p); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				return fmt.Errorf("remove v2 launcher %s: %w", name, rmErr)
			}
		}
	}

	for _, entry := range rec.Planned {
		if e.restoreHook != nil {
			e.restoreHook(entry.Name)
		}
		bak := filepath.Join(backupDir, entry.Name)
		dst := filepath.Join(binDir, entry.Name)
		if _, serr := os.Stat(bak); serr == nil {
			gotBak, herr := fileSHA256Hex(bak)
			if herr != nil {
				return fmt.Errorf("hash backup %s: %w", entry.Name, herr)
			}
			if entry.SHA256 != "" && gotBak != entry.SHA256 {
				return fmt.Errorf("backup digest mismatch for %s", entry.Name)
			}
			data, rerr := os.ReadFile(bak)
			if rerr != nil {
				return fmt.Errorf("read backup %s: %w", entry.Name, rerr)
			}
			mode := entry.Mode
			if mode == 0 {
				mode = 0755
			}
			if werr := putAtomicV2(dst, data, mode); werr != nil {
				return fmt.Errorf("restore %s: %w", entry.Name, werr)
			}
			if entry.SHA256 != "" {
				gotDst, herr := fileSHA256Hex(dst)
				if herr != nil || gotDst != entry.SHA256 {
					return fmt.Errorf("restored digest mismatch for %s", entry.Name)
				}
			}
		} else if errors.Is(serr, os.ErrNotExist) {
			// File was not yet moved to backupDir (crash occurred before this move).
			// Verify the original file in binDir is still intact.
			gotDst, herr := fileSHA256Hex(dst)
			if herr != nil {
				return fmt.Errorf("missing legacy binary %s (neither in backup nor bin): %w", entry.Name, herr)
			}
			if entry.SHA256 != "" && gotDst != entry.SHA256 {
				return fmt.Errorf("legacy binary %s digest mismatch", entry.Name)
			}
		} else {
			return fmt.Errorf("stat backup %s: %w", entry.Name, serr)
		}
	}

	if len(tx.Services) > 0 {
		if rerr := restartLegacyServices(e.Runtime, tx.Services); rerr != nil {
			return fmt.Errorf("restart legacy services: %w", rerr)
		}
	}
	return nil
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
