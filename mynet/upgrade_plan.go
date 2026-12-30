package mynet

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/mynet-club/mynet_agent/mynet/upgrade"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// BuildUpgradePlanV2 is the read-only application entry point.
func BuildUpgradePlanV2(req upgrade.PlanRequestV2) (upgrade.PlanV2, error) {
	p, _, err := PrepareUpgradePlanV2(req)
	return p, err
}

// PrepareUpgradePlanV2 also returns the live verified index snapshot for the executor.
func PrepareUpgradePlanV2(req upgrade.PlanRequestV2) (upgrade.PlanV2, upgrade.IndexSnapshotV2, error) {
	return prepareUpgradePlanV2(req, "")
}

func prepareUpgradePlanV2(req upgrade.PlanRequestV2, confirmedID string) (upgrade.PlanV2, upgrade.IndexSnapshotV2, error) {
	var empty upgrade.IndexSnapshotV2
	policy, _ := upgrade.LoadPolicy(utils.ConfDir())
	if req.Channel == "" {
		req.Channel = policy.Channel
	}
	switch req.Channel {
	case "stable", "beta", "dev":
	default:
		return upgrade.PlanV2{}, empty, fmt.Errorf("invalid upgrade channel %q", req.Channel)
	}
	if req.Package != "" && !upgrade.LogicalPackagesV2[req.Package] {
		return upgrade.PlanV2{}, empty, fmt.Errorf("invalid upgrade package %q", req.Package)
	}
	root := upgrade.InstallRootV2()
	generation, err := upgrade.LoadGenerationV2(root)
	if err != nil {
		return upgrade.PlanV2{}, empty, fmt.Errorf("read active generation: %w", err)
	}
	installed := map[string]upgrade.InstalledPackageV2{}
	if generation.ID == "" {
		// A legacy binary proves presence and version, but does not prove its package contract.
		for _, row := range []struct {
			product   string
			component upgrade.Component
		}{
			{"mynet-agent", upgrade.ComponentMynet}, {"gnb", upgrade.ComponentGNB}, {"utc-client", upgrade.ComponentUTC}, {"mynet-tray", upgrade.ComponentTray},
		} {
			if version, ok := detectInstalledComponentVersion(row.component, nil); ok {
				installed[row.product] = upgrade.InstalledPackageV2{Version: version}
			}
		}
	} else {
		for name, release := range generation.Packages {
			installed[name] = checkInstalledPlanPackage(root, name, release)
		}
	}
	target := upgrade.HostTargetV2()
	updater := installed["mynet-updater"].Version
	if updater == "" {
		updater = "0.0.0"
	}
	installMode, cliPath, managedShell := resolvePlanHostContext(root, target.OS, generation.ID != "")
	in := upgrade.PlanInputV2{
		Request:        req,
		Installed:      installed,
		Target:         target,
		InstallMode:    installMode,
		ManagedShell:   managedShell,
		InstallRoot:    root,
		CLIPath:        cliPath,
		Generation:     generation.ID,
		UpdaterVersion: updater,
		PinnedVersion:  policy.PinnedVersion,
	}
	state := utils.StateDir()
	index := os.Getenv("MYNET_APPS_INDEX")
	if index == "" {
		index = "https://ctl.mynet.club"
	}
	var indexErr error
	scopes, optional := upgrade.PlanIndexScopesV2(in)
	snap, scopes, err := upgrade.FetchPlanIndexesV2(index, state, scopes, optional)
	if err != nil {
		indexErr = err
	} else if decErr := upgrade.DecodePlanIndexesV2(snap, scopes, &in); decErr != nil {
		indexErr = decErr
	} else {
		in.IndexAvailable = true
	}
	if in.IndexAvailable && target.OS == "linux" {
		// A CLI bundle is optional during independent package rollout.
		withBundle := append(scopes, upgrade.IndexScopeV2{Product: "mynet-cli", Channel: req.Channel, Target: target})
		if combined, e := upgrade.FetchIndexSnapshotV2(index, state, withBundle); e == nil {
			if e = upgrade.DecodePlanIndexesV2(combined, withBundle, &in); e != nil {
				in.IndexAvailable = false
				indexErr = e
			} else {
				snap = combined
				scopes = withBundle
			}
		}
	}
	if in.Trust, err = upgrade.LoadIndexTrustV2(state); err != nil {
		in.IndexAvailable = false
		if indexErr == nil {
			indexErr = err
		}
	} else if in.IndexAvailable {
		if checkErr := snap.CheckCurrent(state); checkErr != nil {
			in.IndexAvailable = false
			indexErr = checkErr
		}
	}
	for name, release := range generation.Packages {
		if in.Trust.Artifacts[release.ArchiveSHA256] || in.Trust.Keys[release.Signer] {
			local := installed[name]
			local.Problem = fmt.Sprintf("%s: artifact or signer revoked", name)
			installed[name] = local
		}
	}
	p := upgrade.PlanUpgradeV2(in)
	if !in.IndexAvailable {
		if indexErr != nil {
			p.Warnings = append(p.Warnings, "索引拉取异常: "+summarizePlanIndexError(indexErr))
		}
		return p, empty, nil
	}
	// After a standalone updater upgrade the installed Agent may still be
	// computing installed-only plans. Reproduce that exact projection from
	// this same verified snapshot, never by trusting a client-supplied change.
	if confirmedID != "" && p.ID != confirmedID && req.Package == "" && len(optional) != 0 {
		previous := in
		previousScopes := slices.DeleteFunc(slices.Clone(scopes), func(scope upgrade.IndexScopeV2) bool {
			_, installedBefore := installed[scope.Product]
			return !installedBefore && slices.Contains(optional, scope)
		})
		if err := upgrade.DecodePlanIndexesV2(snap, previousScopes, &previous); err == nil {
			if old := upgrade.PlanUpgradeV2(previous); old.ID == confirmedID {
				return old, snap, nil
			}
		}
	}
	return p, snap, nil
}

func summarizePlanIndexError(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.TrimSpace(err.Error())
	if len(msg) > 180 {
		msg = msg[:180] + "…"
	}
	return msg
}

func checkInstalledPlanPackage(root, name string, release upgrade.ReleaseV2) upgrade.InstalledPackageV2 {
	local := upgrade.InstalledPackageV2{Version: release.Version}
	dir := upgrade.ReleaseDirV2(root, name, release.BuildID)
	raw, err := os.ReadFile(filepath.Join(dir, upgrade.PackageManifestFilenameV2))
	if err != nil {
		local.Problem = fmt.Sprintf("%s: MANIFEST.json missing or unreadable", name)
		return local
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != release.ManifestSHA256 {
		local.Problem = fmt.Sprintf("%s: MANIFEST.json digest mismatch", name)
		return local
	}
	manifest, err := upgrade.ValidatePackageManifestV2Raw(raw)
	if err != nil || manifest.Package != name || manifest.BuildID != release.BuildID || manifest.Version != release.Version {
		local.Problem = fmt.Sprintf("%s: MANIFEST.json contradicts active receipt", name)
		return local
	}
	sig, err := os.ReadFile(filepath.Join(dir, upgrade.PackageManifestSigFilenameV2))
	if err != nil || upgrade.VerifyRawSignatureV2(upgrade.DomainPackageManifestV2, raw, string(sig), upgrade.TrustedReleasePublicKeys) != nil {
		local.Problem = fmt.Sprintf("%s: MANIFEST.json signature failed", name)
		return local
	}
	local.Manifest = manifest
	for _, path := range sortedPlanFiles(manifest.Files) {
		digest, err := planFileSHA256(filepath.Join(dir, filepath.FromSlash(path)))
		if err != nil || digest != manifest.Files[path] {
			local.Problem = fmt.Sprintf("%s: %s integrity check failed", name, path)
			return local
		}
	}
	return local
}

func sortedPlanFiles(files map[string]string) []string {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func planFileSHA256(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// resolvePlanHostContext derives the target device's install_mode and CLI
// executable path from the local installation root and receipt metadata so
// remote or local GUIs never have to guess platform paths from browser UA.
func resolvePlanHostContext(root, targetOS string, hasV2Generation bool) (installMode, cliPath, managedShell string) {
	receipt, err := upgrade.LoadInstallReceiptV2(root)
	if err != nil {
		// Never infer shell ownership from a partially decoded receipt.
		receipt = upgrade.InstallReceiptV2{}
	}
	mode := strings.TrimSpace(receipt.InstallMode)
	owner := strings.TrimSpace(receipt.Owner)
	switch {
	case targetOS == "openwrt" && owner != "":
		installMode = "openwrt-" + owner
	case mode != "":
		installMode = mode
	case hasV2Generation:
		if targetOS != "" {
			installMode = targetOS + "-v2"
		} else {
			installMode = "v2"
		}
	default:
		installMode = "legacy"
	}

	switch targetOS {
	case "windows":
		currentExe := filepath.Join(root, "current", "bin", "mynet.exe")
		shimCmd := filepath.Join(root, "bin", "mynet.cmd")
		if _, err := os.Stat(currentExe); err == nil {
			cliPath = currentExe
		} else if _, err := os.Stat(shimCmd); err == nil {
			cliPath = shimCmd
		} else {
			cliPath = currentExe
		}
	case "openwrt":
		v2Bin := filepath.Join(root, "bin", "mynet")
		if _, err := os.Stat(v2Bin); err == nil {
			cliPath = v2Bin
		} else if _, err := os.Stat("/usr/sbin/mynet"); err == nil {
			cliPath = "/usr/sbin/mynet"
		} else {
			cliPath = v2Bin
		}
	case "darwin", "linux":
		cliPath = filepath.Join(root, "bin", "mynet")
	default:
		if root != "" {
			cliPath = filepath.Join(root, "bin", "mynet")
		}
	}
	return installMode, cliPath, receipt.ManagedShell()
}
