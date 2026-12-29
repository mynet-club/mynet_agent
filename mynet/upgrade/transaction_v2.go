package upgrade

import (
	"crypto/rand"

	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"strings"
	"time"
)

func (e ExecutorV2) stage(file string, c ChangeV2, plan *PlanV2, snap *IndexSnapshotV2) (string, ReleaseV2, error) {
	var r ReleaseV2
	info, err := os.Stat(file)
	if err != nil {
		return "", r, err
	}
	if !info.Mode().IsRegular() {
		return "", r, errors.New("package must be a regular file")
	}
	sum, err := fileSHA256Hex(file)
	if err != nil {
		return "", r, err
	}
	sig, err := os.ReadFile(file + ".sig")
	if err != nil {
		return "", r, err
	}
	if err = verifyRaw(string(sig), []byte(fmt.Sprintf("%s\nsize=%d\nsha256=%s\n", FileSignDomain, info.Size(), sum)), e.Keys); err != nil {
		return "", r, err
	}
	signer := strings.Split(strings.TrimSpace(string(sig)), ":")[1]
	if plan != nil && (c.SHA256 != sum || c.Size != info.Size()) {
		return "", r, errors.New("archive differs from plan")
	}
	s, err := VerifyAndStagePackageV2(file, StagePackageOptionsV2{StagingRoot: filepath.Join(e.Root, "staging"), ExpectedArchiveSHA256: sum, ExpectedTarget: &e.Target, ExpectedPackage: c.Package, ExpectedVersion: c.To, ExpectedBuildID: c.BuildID, ExpectedManifestSHA256: c.ManifestSHA256, CurrentUpdaterVersion: UpdaterVersionV2, TrustedPublicKeys: e.Keys})
	if err != nil {
		return "", r, err
	}
	defer s.Cleanup()
	m := s.Manifest
	if retiredGNBArchive(m.Package, sum) {
		return "", r, errors.New("gnb: retired archive")
	}
	if plan != nil {
		if err = CheckCandidateProjectionV2(*snap, plan.Channel, m, sum, s.ManifestSHA256); err != nil {
			return "", r, err
		}
	}
	r = ReleaseV2{BuildID: m.BuildID, Version: m.Version, ManifestSHA256: s.ManifestSHA256, ArchiveSHA256: sum, Signer: signer}
	dir := ReleaseDirV2(e.Root, m.Package, m.BuildID)
	if _, err = os.Stat(dir); err == nil {
		h, err := fileSHA256Hex(filepath.Join(dir, PackageManifestFilenameV2))
		if err != nil || h != r.ManifestSHA256 {
			return "", r, errors.New("build ID collision")
		}
		return m.Package, r, nil
	}
	mf := filepath.Join(s.PayloadDir, PackageManifestFilenameV2)
	if err = putAtomicV2(mf, s.ManifestRaw, 0644); err != nil {
		return "", r, err
	}
	if err = putAtomicV2(mf+".sig", []byte(s.Signature), 0644); err != nil {
		return "", r, err
	}
	if err = os.MkdirAll(filepath.Dir(dir), 0755); err != nil {
		return "", r, err
	}
	if err = os.Chmod(s.PayloadDir, 0755); err != nil {
		return "", r, err
	}
	if err = os.Rename(s.PayloadDir, dir); err != nil {
		return "", r, err
	}
	return m.Package, r, nil
}

func (e ExecutorV2) lock() (func(), error) {
	if !filepath.IsAbs(e.Root) || e.Runtime == nil || len(e.Keys) == 0 {
		return nil, errors.New("missing updater configuration")
	}
	if err := os.MkdirAll(e.Root, 0755); err != nil {
		return nil, err
	}
	return LockUpdates(e.Root)
}
func (e ExecutorV2) Apply(files []string, p *PlanV2, s *IndexSnapshotV2, key string) (TransactionV2, error) {
	return e.execute(files, p, s, key, "")
}
func (e ExecutorV2) Rollback(generation, key string) (TransactionV2, error) {
	if generation == "" || key == "" {
		return TransactionV2{}, errors.New("missing rollback generation or key")
	}
	return e.execute(nil, nil, nil, key, generation)
}
func (e ExecutorV2) execute(files []string, p *PlanV2, s *IndexSnapshotV2, key, rollback string) (tx TransactionV2, err error) {
	unlock, err := e.lock()
	if err != nil {
		return tx, err
	}
	defer unlock()
	last, err := e.recoverLocked()
	if err != nil {
		return last, err
	}
	planID := "offline"
	if p != nil {
		planID = p.ID
	} else if rollback != "" {
		planID = "rollback-" + rollback
	}
	if key != "" && last.Key == key {
		if last.Plan != planID {
			return last, errors.New("key already used")
		}
		if last.Phase != "COMMITTED" {
			return last, errors.New("transaction already failed")
		}
		return last, nil
	}
	old, err := LoadGenerationV2(e.Root)
	if err != nil {
		return tx, err
	}
	var dlNeed, unpNeed int64
	if p != nil {
		if key == "" || s == nil || p.Generation != old.ID || !time.Now().Before(p.ExpiresAt) || len(p.Changes) != len(files) || (p.Strategy != "components" && p.Strategy != "repair") {
			return tx, errors.New("stale or ineligible plan")
		}
		if err = checkDiskSpace(e.Root, p.PeakSpace); err != nil {
			return tx, err
		}
		dlNeed = p.DownloadSize
		unpNeed = p.PeakSpace - p.DownloadSize
		if unpNeed < 0 {
			unpNeed = p.PeakSpace
		}
	} else {
		for _, f := range files {
			if st, serr := os.Stat(f); serr == nil {
				dlNeed += st.Size()
				unpNeed += st.Size() * 2
			}
		}
	}
	owner := ""
	if old.ID == "" && e.Target.OS == "openwrt" {
		owner = OpenWrtOwnerStandaloneTgz
	}
	if err = preflightOpenWrtWriteV2(e.Root, e.Target, dlNeed, unpNeed, owner); err != nil {
		return tx, err
	}
	id := fmt.Sprintf("tx-%x", randomID())
	next := GenerationV2{ID: id, Packages: maps.Clone(old.Packages)}
	var changed []string
	if rollback != "" {
		if rollback != old.ID {
			return tx, errors.New("generation has changed")
		}
		ref, err := os.ReadFile(filepath.Join(e.Root, "previous"))
		if err != nil {
			return tx, err
		}
		next, err = loadGeneration(e.Root, strings.TrimSpace(string(ref)))
		if err != nil {
			return tx, err
		}
		for name, r := range next.Packages {
			if old.Packages[name] != r {
				changed = append(changed, name)
			}
		}
		for name := range old.Packages {
			if _, ok := next.Packages[name]; !ok {
				changed = append(changed, name)
			}
		}
	} else if len(files) == 0 {
		return tx, errors.New("empty installation")
	}
	tx = TransactionV2{ID: id, Key: key, Plan: planID, Old: old.ID, Next: next.ID}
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
	for i, f := range files {
		var c ChangeV2
		if p != nil {
			c = p.Changes[i]
		}
		name, r, err := e.stage(f, c, p, s)
		if err != nil {
			return tx, err
		}
		if seen[name] {
			return tx, errors.New("duplicate package")
		}
		seen[name] = true
		if prev, ok := old.Packages[name]; ok {
			cmp, err := CompareVersionsV2(r.Version, prev.Version)
			if err != nil || cmp < 0 || cmp == 0 && r != prev {
				return tx, fmt.Errorf("%s: downgrade or version conflict", name)
			}
			if r == prev {
				continue
			}
		}
		next.Packages[name] = r
		changed = append(changed, name)
	}
	if len(changed) == 0 {
		return tx, errors.New("no changes")
	}
	if err = e.validate(next); err != nil {
		return tx, err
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
	restart := tx.Services
	if rollback != "" || p != nil {
		restart, err = serviceTransitionV2(old, next, tx.Services)
		if err != nil {
			return tx, err
		}
	}
	if p != nil {
		for _, c := range p.Changes {
			if err = s.CheckActivation(e.State, IndexScopeV2{Product: c.Package, Channel: p.Channel}, c.SHA256, next.Packages[c.Package].Signer); err != nil {
				return tx, err
			}
		}
	}
	shell, err := e.prepareShell(&tx, old, next, changed)
	if err != nil {
		return tx, err
	}
	if err = e.record(&tx, "PREPARED"); err != nil {
		return tx, err
	}
	if err = e.Runtime.Stop(tx.Services); err != nil {
		return tx, err
	}
	if shell != nil {
		if _, err = shellProcess(shell.live, shell.product, true, &tx.ShellSession); err != nil {
			return tx, err
		}
		if err = shell.swap(); err != nil {
			return tx, err
		}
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
	if err = e.Runtime.StartAndCheck(next, restart); err != nil {
		return tx, err
	}
	if shell != nil && shell.running {
		if err = launchShell(shell.live, shell.product, &tx.ShellSession); err != nil {
			return tx, err
		}
	}
	if owner == OpenWrtOwnerStandaloneTgz {
		if err = SaveInstallReceiptV2(e.Root, InstallReceiptV2{Edition: inferEditionFromPackages(next.Packages), InstallMode: "openwrt", Owner: owner, Target: e.Target, Generation: next.ID}); err != nil {
			return tx, err
		}
	}
	if err = e.record(&tx, "COMMITTED"); err != nil {
		return tx, err
	}
	return tx, e.finalize(tx)
}

// The receipt owns UTC only after the first install. An existing independent
// service must be migrated explicitly. On rollback, stop a removed service
// without restarting it; keep the original service list for failure recovery.
func serviceTransitionV2(old, next GenerationV2, running []string) ([]string, error) {
	_, had := old.Packages["utc-client"]
	_, has := next.Packages["utc-client"]
	isUTC := func(unit string) bool { return unit == "utcd" || unit == "utc-edge" }
	if !had && has && slices.ContainsFunc(running, isUTC) {
		return nil, errors.New("cannot adopt an independently running UTC service during online installation")
	}
	if had && !has {
		return slices.DeleteFunc(slices.Clone(running), isUTC), nil
	}
	return running, nil
}

func randomID() []byte { b := make([]byte, 12); rand.Read(b); return b }
func (e ExecutorV2) finalize(tx TransactionV2) error {
	// Also runs on recovery after a crash between COMMITTED and receipt refresh.
	// Never invent ownership for installations without a receipt.
	r, err := LoadInstallReceiptV2(e.Root)
	if err != nil {
		return fmt.Errorf("load install receipt: %w", err)
	}
	if r.Schema != 0 || r.Generation != "" {
		active, err := LoadGenerationV2(e.Root)
		if err != nil {
			return err
		}
		version := active.Packages["mynet-agent"].Version
		if active.ID == tx.Next && (r.Generation != active.ID || r.EffectiveVersion != version) {
			r.Generation, r.EffectiveVersion, r.UpdatedAt = active.ID, version, time.Now().UTC()
			if err := SaveInstallReceiptV2(e.Root, r); err != nil {
				return fmt.Errorf("refresh committed install receipt: %w", err)
			}
		}
	}
	if tx.Old == "" || tx.Old == tx.Next {
		return nil
	}
	path := filepath.Join(e.Root, "previous")
	b, _ := os.ReadFile(path)
	if string(b) == tx.Old {
		return nil
	}
	if err := putAtomicV2(path, []byte(tx.Old), 0644); err != nil {
		return err
	}
	// Only retire the preceding generation's own unreferenced releases.
	stale, err := loadGeneration(e.Root, string(b))
	if err != nil || stale.ID == tx.Next {
		return nil
	}
	a, err := loadGeneration(e.Root, tx.Next)
	if err != nil {
		return err
	}
	prev, err := loadGeneration(e.Root, tx.Old)
	if err != nil {
		return err
	}
	for name, r := range stale.Packages {
		if a.Packages[name].BuildID != r.BuildID && prev.Packages[name].BuildID != r.BuildID {
			os.RemoveAll(ReleaseDirV2(e.Root, name, r.BuildID))
		}
	}
	finalizeOpenWrtV2(e.Root, e.Target, tx.Next, tx.Old)
	return nil
}
func (e ExecutorV2) restore(tx *TransactionV2) error {
	if err := e.record(tx, "ROLLING_BACK"); err != nil {
		return err
	}
	if err := e.Runtime.Stop(tx.Services); err != nil {
		return err
	}
	active := filepath.Join(e.Root, "active")
	if tx.Old == "" {
		if err := os.Remove(active); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := syncActiveLinkV2(e.Root, ""); err != nil {
			return err
		}
		if err := e.restoreLegacyMigration(tx); err != nil {
			return err
		}
	} else {
		old, err := loadGeneration(e.Root, tx.Old)
		if err != nil {
			return err
		}
		if err = e.validate(old); err != nil {
			return fmt.Errorf("recovery requires trusted previous generation: %w", err)
		}
		if err = syncUpdaterBinaryV2(e.Root, old); err != nil {
			return err
		}
		if err = putAtomicV2(active, []byte(old.ID), 0644); err != nil {
			return err
		}
		if err = syncActiveLinkV2(e.Root, old.ID); err != nil {
			return err
		}
		if err = e.Runtime.StartAndCheck(old, tx.Services); err != nil {
			return err
		}
	}
	if err := e.restoreShell(*tx); err != nil {
		return err
	}
	return e.record(tx, "ROLLED_BACK")
}
func (e ExecutorV2) Recover() (TransactionV2, error) {
	unlock, err := e.lock()
	if err != nil {
		return TransactionV2{}, err
	}
	defer unlock()
	return e.recoverLocked()
}
func (e ExecutorV2) recoverLocked() (TransactionV2, error) {
	tx, err := StatusV2(e.Root)
	if err != nil {
		return tx, err
	}
	switch tx.Phase {
	case "COMMITTED":
		err = e.finalize(tx)
	case "STAGING":
		err = e.record(&tx, "FAILED")
	case "PREPARED", "ACTIVATED", "HEALTH_CHECKING", "ROLLING_BACK":
		err = e.restore(&tx)
	case "", "FAILED", "ROLLED_BACK":
	default:
		err = errors.New("unknown transaction state")
	}
	return tx, err
}

// RecoverAtBoot runs before systemd starts the dependent units. Starting those
// units from here would deadlock the boot transaction.
func (e ExecutorV2) RecoverAtBoot() (TransactionV2, error) {
	e.Runtime = bootRuntimeV2{e.Runtime}
	return e.Recover()
}

type bootRuntimeV2 struct{ RuntimeV2 }

func (bootRuntimeV2) Stop([]string) error                        { return nil }
func (bootRuntimeV2) StartAndCheck(GenerationV2, []string) error { return nil }
func (bootRuntimeV2) StartOnly([]string) error                   { return nil }

// activateGeneration is called only after PREPARED is durable. Replacing the
// stable updater during preflight would leave it ahead of active on failure.
func (e ExecutorV2) activateGeneration(next GenerationV2) error {
	if err := syncUpdaterBinaryV2(e.Root, next); err != nil {
		return err
	}
	if err := putAtomicV2(filepath.Join(e.Root, "active"), []byte(next.ID), 0644); err != nil {
		return err
	}
	return syncActiveLinkV2(e.Root, next.ID)
}
