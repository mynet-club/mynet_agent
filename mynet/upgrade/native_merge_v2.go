package upgrade

import (
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"time"
)

// NativeApplyOptionsV2 controls how a native OS installer (macOS .pkg or
// Windows NSIS .exe) applies bundled signed v2 packages onto an existing host.
type NativeApplyOptionsV2 struct {
	AllowDowngrade bool
	RejectOlder    bool // Fail a preserve-only install unless downgrade was explicitly allowed.
	Edition        string
	NativeVersion  string
	InstallMode    string
	Owner          string
}

// ApplyNativeBundle integrates a native installer's bundled signed packages
// into the v2 generational store:
//   - If an un-migrated legacy flat layout is present, it delegates to MigrateFromLegacy.
//   - If an active v2 generation already exists, any installed package that is
//     strictly newer than the installer's bundled copy is PRESERVED (provided
//     the merged set satisfies ValidateSetV2) unless AllowDowngrade is explicitly set.
//   - If an older installer attempts to downgrade an installed package and the
//     newer package cannot be preserved compatibly, the operation fails closed
//     without modifying the active generation (preventing downgrade bypass).
func (e ExecutorV2) ApplyNativeBundle(files []string, key string, opts NativeApplyOptionsV2) (tx TransactionV2, err error) {
	if err := preflightOpenWrtWriteV2(e.Root, e.Target, 0, 0, opts.Owner); err != nil {
		return tx, err
	}
	layout, err := DetectLegacyLayoutV2(e.Root)
	if err != nil {
		return tx, err
	}
	if !layout.HasActiveV2 && layout.IsLegacy {
		return e.MigrateFromLegacy(files, key)
	}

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
		if last.Plan != "native-bundle" {
			return last, errors.New("key already used")
		}
		if last.Phase != "COMMITTED" {
			return last, errors.New("native bundle transaction already failed")
		}
		return last, nil
	}
	if len(files) == 0 {
		return tx, errors.New("empty native bundle package set")
	}

	old, err := LoadGenerationV2(e.Root)
	if err != nil {
		return tx, err
	}
	id := fmt.Sprintf("tx-%x", randomID())
	next := GenerationV2{ID: id, Packages: maps.Clone(old.Packages)}
	if next.Packages == nil {
		next.Packages = map[string]ReleaseV2{}
	}
	tx = TransactionV2{ID: id, Key: key, Plan: "native-bundle", Old: old.ID, Next: next.ID}
	if err = e.record(&tx, "STAGING"); err != nil {
		return tx, err
	}
	defer func() {
		if err != nil {
			tx.Reason = err.Error()
			if tx.Phase == "PREPARED" || tx.Phase == "ACTIVATED" || tx.Phase == "HEALTH_CHECKING" {
				err = errors.Join(err, e.restore(&tx))
			} else if tx.Phase != "COMMITTED" {
				err = errors.Join(err, e.record(&tx, "FAILED"))
			}
		}
	}()

	seen := map[string]bool{}
	var changed []string
	var preservedNewer []string
	for _, f := range files {
		name, r, serr := e.stage(f, ChangeV2{}, nil, nil)
		if serr != nil {
			return tx, serr
		}
		if seen[name] {
			return tx, errors.New("duplicate package in native bundle")
		}
		seen[name] = true
		if prev, ok := old.Packages[name]; ok {
			cmp, cerr := CompareVersionsV2(r.Version, prev.Version)
			if cerr != nil {
				return tx, fmt.Errorf("%s: invalid version comparison: %w", name, cerr)
			}
			if cmp < 0 {
				if !opts.AllowDowngrade {
					// Preserve the newer installed package rather than downgrading it.
					preservedNewer = append(preservedNewer, name)
					continue
				}
			} else if cmp == 0 && (r == prev || !opts.AllowDowngrade) {
				// A different build with equal precedence cannot prove it is newer.
				// Keep the active package and validate its dependencies below.
				continue
			}
		}
		next.Packages[name] = r
		changed = append(changed, name)
	}

	if len(changed) == 0 {
		if err = e.validate(old); err != nil {
			return tx, err
		}
		tx.Next = old.ID
		if len(preservedNewer) > 0 {
			if opts.RejectOlder {
				return tx, fmt.Errorf("installer is older than installed packages (%v); downgrade blocked", preservedNewer)
			}
			// Keep the original installer provenance when nothing was applied.
			tx.Reason = fmt.Sprintf("preserved newer installed packages %v; no downgrade applied", preservedNewer)
		} else if err = e.saveNativeReceipt(old, opts); err != nil {
			return tx, err
		}
		if err = e.record(&tx, "COMMITTED"); err == nil {
			err = e.finalize(tx)
		}
		return tx, err
	}

	if err = e.validate(next); err != nil {
		return tx, fmt.Errorf("merged native bundle incompatible (preserved=%v): %w", preservedNewer, err)
	}
	if err = e.Runtime.Preflight(next, changed); err != nil {
		return tx, err
	}
	if err = saveJSONV2(filepath.Join(e.Root, "generations", next.ID+".json"), next); err != nil {
		return tx, err
	}
	if tx.Services, err = e.Runtime.Running(changed); err != nil {
		return tx, err
	}
	if err = e.record(&tx, "PREPARED"); err != nil {
		return tx, err
	}
	if err = e.Runtime.Stop(tx.Services); err != nil {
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
	if err = e.saveNativeReceipt(next, opts); err != nil {
		return tx, err
	}
	if err = e.record(&tx, "COMMITTED"); err != nil {
		return tx, err
	}
	return tx, e.finalize(tx)
}

func (e ExecutorV2) saveNativeReceipt(next GenerationV2, opts NativeApplyOptionsV2) error {
	edition := opts.Edition
	if edition == "" {
		edition = inferEditionFromPackages(next.Packages)
	}
	installMode := opts.InstallMode
	if installMode == "" {
		installMode = "native-v2"
	}
	owner := opts.Owner
	if owner == "" {
		owner = "native-installer"
	}
	return SaveInstallReceiptV2(e.Root, InstallReceiptV2{
		Schema:           2,
		Edition:          edition,
		InstallMode:      installMode,
		Owner:            owner,
		Target:           e.Target,
		Generation:       next.ID,
		NativeVersion:    opts.NativeVersion,
		EffectiveVersion: next.Packages["mynet-agent"].Version,
		UpdatedAt:        time.Now().UTC(),
	})
}
