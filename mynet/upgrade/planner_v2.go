package upgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"
)

type PlanRequestV2 struct {
	Channel string
	Package string
}

type CandidateV2 struct {
	Version        string
	BuildID        string `json:"build_id"`
	Channel        string
	Target         PackageTargetV2
	Size           int64
	UnpackedSize   int64 `json:"unpacked_size"`
	URL            string
	SHA256         string
	SignatureRef   string `json:"signature_ref"`
	ManifestSHA256 string `json:"manifest_sha256"`
	Provides       map[string]ProvidedInterfaceV2
	Requires       map[string]map[string]any
	Install        InstallDirectiveV2
	Paused         bool
	Revoked        bool
}

type PlanV2 struct {
	ID                   string            `json:"plan_id"`
	Generation           string            `json:"generation"`
	Channel              string            `json:"channel"`
	RequestedPackage     string            `json:"requested_package,omitempty"`
	TargetOS             string            `json:"target_os,omitempty"`
	InstallMode          string            `json:"install_mode,omitempty"`
	InstallRoot          string            `json:"install_root,omitempty"`
	CLIPath              string            `json:"cli_path,omitempty"`
	Health               string            `json:"health"`
	Availability         string            `json:"availability"`
	Strategy             string            `json:"strategy"`
	Baseline             string            `json:"baseline"`
	Problems             []string          `json:"problems,omitempty"`
	Warnings             []string          `json:"warnings,omitempty"`
	Changes              []ChangeV2        `json:"changes,omitempty"`
	IndexDigests         map[string]string `json:"index_digests,omitempty"`
	ExpiresAt            time.Time         `json:"expires_at"`
	DownloadSize         int64             `json:"download_size"`
	PeakSpace            int64             `json:"peak_space"`
	RequiresPrivilege    bool              `json:"requires_privilege"`
	RequiresConfirmation bool              `json:"requires_confirmation"`
}

type ChangeV2 struct {
	Package        string   `json:"package"`
	From           string   `json:"from,omitempty"`
	To             string   `json:"to"`
	BuildID        string   `json:"build_id"`
	SHA256         string   `json:"sha256"`
	ManifestSHA256 string   `json:"manifest_sha256"`
	URL            string   `json:"url"`
	SignatureRef   string   `json:"signature_ref"`
	Size           int64    `json:"size"`
	UnpackedSize   int64    `json:"unpacked_size"`
	Restart        []string `json:"restart"`
}

type PlanInputV2 struct {
	Request        PlanRequestV2
	Target         PackageTargetV2
	InstallMode    string
	ManagedShell   string // From the local installation receipt, never a request parameter.
	InstallRoot    string
	CLIPath        string
	Generation     string
	Installed      map[string]InstalledPackageV2
	Candidates     map[string][]CandidateV2
	IndexDigests   map[string]string
	ExpiresAt      time.Time
	Trust          IndexTrustV2
	IndexAvailable bool
	UpdaterVersion string
	PinnedVersion  string
	Bundle         *BundleBaselineV2
}

type InstalledPackageV2 struct {
	Version  string
	Manifest *PackageManifestV2
	Problem  string
}

// ValidateSetV2 checks both existing and proposed dependents against all providers.
func ValidateSetV2(manifests map[string]PackageManifestV2) error {
	problems := validateSet(manifests)
	if len(problems) > 0 {
		return fmt.Errorf("%s", strings.Join(problems, "; "))
	}
	return nil
}

func validateSet(manifests map[string]PackageManifestV2) []string {
	var problems []string
	for _, name := range sortedKeys(manifests) {
		for _, dependency := range sortedKeys(manifests[name].Requires) {
			requirements := manifests[name].Requires[dependency]
			provider, found := manifests[dependency]
			optional, _ := requirements["optional"].(bool)
			if !found && optional {
				continue
			}
			for _, iface := range sortedKeys(requirements) {
				if iface == "optional" || iface == "condition" {
					continue
				}
				entry, _ := requirements[iface].(map[string]any)
				rangeExpr, _ := entry["range"].(string)
				var features []string
				switch values := entry["features"].(type) {
				case []any:
					for _, f := range values {
						if fs, ok := f.(string); ok {
							features = append(features, fs)
						}
					}
				case []string:
					features = values
				}
				actual := provider.Provides[iface]
				matches, err := MatchVersionRangeV2(actual.Version, rangeExpr)
				if !matches || err != nil || !MatchCapabilitiesV2(actual.Features, features) {
					problems = append(problems, fmt.Sprintf("%s requires %s/%s %s %v, actual %q %v", name, dependency, iface, rangeExpr, features, actual.Version, actual.Features))
				}
			}
		}
	}
	return problems
}

func sortedKeys[T any](m map[string]T) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func projectedManifest(packageName string, c CandidateV2) PackageManifestV2 {
	return PackageManifestV2{Package: packageName, Version: c.Version, BuildID: c.BuildID, Target: c.Target, Provides: c.Provides, Requires: c.Requires, Install: c.Install}
}

// PlanIndexScopesV2 keeps the managed core and explicit upgrade requests
// mandatory. An unpublished optional index cannot hide an available core
// update. Its installed manifest still participates in every compatibility check.
func PlanIndexScopesV2(in PlanInputV2) (required, optional []IndexScopeV2) {
	for _, name := range []string{"mynet-updater", "mynet-agent", "gnb", "utc-client", "mynet-gui", "mynet-desktop", "mynet-tray", "luci-app-mynet"} {
		if _, installed := in.Installed[name]; !installed {
			continue
		}
		scope := IndexScopeV2{Product: name, Channel: in.Request.Channel}
		switch name {
		case "mynet-updater", "mynet-agent", "gnb", in.Request.Package:
			required = append(required, scope)
		default:
			optional = append(optional, scope)
		}
	}
	for _, name := range addablePackagesV2(in) {
		optional = append(optional, IndexScopeV2{Product: name, Channel: in.Request.Channel})
	}
	return required, optional
}

// addablePackagesV2 limits first installs to managed V2 generations. A legacy
// updater must bootstrap independently before an all-components plan can grow.
func addablePackagesV2(in PlanInputV2) []string {
	if in.Generation == "" {
		return nil
	}
	for _, name := range []string{"mynet-agent", "gnb", "mynet-updater"} {
		if local := in.Installed[name]; local.Manifest == nil || local.Problem != "" {
			return nil
		}
	}
	if cmp, err := CompareVersionsV2(in.UpdaterVersion, "1.1.7"); err != nil || cmp < 0 {
		return nil
	}
	var products []string
	switch in.Target.OS {
	case "linux", "windows", "darwin":
		products = []string{"mynet-gui", "utc-client"}
	case "openwrt":
		// OpenWrt uses the native LuCI package, not the desktop GUI.
		products = []string{"utc-client"}
	}
	return slices.DeleteFunc(products, func(name string) bool {
		_, installed := in.Installed[name]
		return installed || in.Request.Package != "" && in.Request.Package != name
	})
}

// PlanUpgradeV2 performs no IO. It searches combinations of installed packages,
// allowing a coordinated upgrade when unchanged peers reject a single change.
func PlanUpgradeV2(in PlanInputV2) PlanV2 {
	p := PlanV2{
		Generation:       in.Generation,
		Channel:          in.Request.Channel,
		RequestedPackage: in.Request.Package,
		TargetOS:         in.Target.OS,
		InstallMode:      in.InstallMode,
		InstallRoot:      in.InstallRoot,
		CLIPath:          in.CLIPath,
		Health:           "healthy",
		Availability:     "unknown",
		Strategy:         "none",
		Baseline:         "unknown",
		IndexDigests:     in.IndexDigests,
		ExpiresAt:        in.ExpiresAt,
	}
	current := map[string]PackageManifestV2{}
	unknown := len(in.Installed) == 0
	for _, name := range sortedKeys(in.Installed) {
		local := in.Installed[name]
		if local.Manifest != nil {
			current[name] = *local.Manifest
		} else {
			unknown = true
			current[name] = PackageManifestV2{Package: name, Version: local.Version}
		}
		if local.Problem != "" {
			p.Problems = append(p.Problems, local.Problem)
			p.Health = "corrupted"
		}
	}
	conflicts := validateSet(current)
	p.Problems = append(p.Problems, conflicts...)
	if p.Health != "corrupted" {
		if unknown {
			p.Health = "unknown"
		} else if len(conflicts) > 0 {
			p.Health = "incompatible"
		}
	}
	if in.Bundle != nil {
		p.Baseline = in.Bundle.compareVersions(in.Installed)
	}
	if !in.IndexAvailable {
		p.Warnings = append(p.Warnings, "可信索引不可用，只展示本机状态")
		return finishPlan(p)
	}
	var additions []string
	if p.Health == "healthy" {
		additions = addablePackagesV2(in)
	}
	if in.Request.Package != "" {
		if _, ok := in.Installed[in.Request.Package]; !ok && !slices.Contains(additions, in.Request.Package) {
			p.Strategy = "blocked"
			p.Problems = append(p.Problems, "指定组件未安装")
			return finishPlan(p)
		}
	}
	p.Availability = "current"
	names := append(sortedKeys(in.Installed), additions...)
	options := map[string][]CandidateV2{}
	for _, name := range names {
		// Retain all installed manifests for dependency and integrity checks,
		// but never offer a shell the executor cannot replace. Filter before
		// setting availability so a stale tray cannot keep Desktop "updatable".
		if in.InstallMode == "native-v2" && isShell(name) && name != in.ManagedShell {
			if in.Request.Package == name {
				p.Strategy = "blocked"
				p.Availability = "unknown"
				p.Problems = append(p.Problems, "当前安装回执不允许单独更新 "+name)
				return finishPlan(p)
			}
			continue
		}
		local := in.Installed[name]
		for _, c := range in.Candidates[name] {
			if c.Paused || c.Revoked || retiredGNBArchive(name, c.SHA256) || in.Trust.Artifacts[c.SHA256] || !ChannelAllows(in.Request.Channel, c.Channel) || MatchPackageTargetV2(c.Target, in.Target) != nil {
				continue
			}
			if name == "utc-client" && c.Target.PlatformIndependent || name == "mynet-gui" && in.Target.OS == "openwrt" {
				continue
			}
			v, err := ParsePackageVersionV2(name, c.Version)
			if err != nil || (c.Channel == "stable" && len(v.Prerelease) > 0) {
				continue
			}
			if name == "mynet-agent" && in.PinnedVersion != "" && c.Version != strings.TrimPrefix(in.PinnedVersion, "v") {
				continue
			}
			if local.Version != "" {
				cmp, e := CompareVersionsV2(c.Version, local.Version)
				if e != nil || cmp < 0 || (cmp == 0 && local.Problem == "") {
					continue
				}
			}
			if in.Request.Package == "" || name == in.Request.Package {
				p.Availability = "updates_available"
			}
			m := projectedManifest(name, c)
			if ValidateInstallRequirementsV2(&m, in.UpdaterVersion, nil) != nil || c.Install.RebootRequired || name == "luci-app-mynet" || (isShell(name) && !onlineShellCandidate(in, c)) {
				continue
			}
			options[name] = append(options[name], c)
		}
		slices.SortFunc(options[name], func(a, b CandidateV2) int {
			if cmp, _ := CompareVersionsV2(b.Version, a.Version); cmp != 0 {
				return cmp
			}
			if cmp := strings.Compare(a.BuildID, b.BuildID); cmp != 0 {
				return cmp
			}
			return strings.Compare(a.SHA256, b.SHA256)
		})
	}
	if p.Availability == "current" && slices.Contains(additions, in.Request.Package) {
		p.Availability = "unknown"
		p.Strategy = "blocked"
		p.Problems = append(p.Problems, "当前平台或渠道没有可增装的可信组件")
		return finishPlan(p)
	}
	if p.Availability == "current" && p.Health != "corrupted" && p.Health != "incompatible" {
		return finishPlan(p)
	}

	winner := map[string]CandidateV2(nil)
	winnerScore := len(names) + 1
	winnerRestarts := 0
	selected := map[string]CandidateV2{}
	var search func(int)
	search = func(i int) {
		// Explicit package requests minimize dependencies. An all request
		// takes the largest compatible set in one transaction.
		if in.Request.Package == "" && winner != nil && len(selected)+len(names)-i < winnerScore {
			return
		}
		if in.Request.Package != "" && len(selected) > winnerScore {
			return
		}
		if i == len(names) {
			if len(selected) == 0 || (len(selected) > 1 && selected["mynet-updater"].BuildID != "") {
				return
			}
			if in.Request.Package != "" && selected[in.Request.Package].BuildID == "" {
				return
			}
			set := make(map[string]PackageManifestV2, len(current))
			for k, v := range current {
				if candidate, ok := selected[k]; ok {
					set[k] = projectedManifest(k, candidate)
					continue
				}
				if in.Installed[k].Problem != "" {
					return
				}
				set[k] = v
			}
			// First installs have no previous manifest. Validate them as both
			// providers and consumers, including previously absent optional edges.
			for _, name := range additions {
				if candidate, ok := selected[name]; ok {
					set[name] = projectedManifest(name, candidate)
				}
			}
			if ValidateSetV2(set) != nil {
				return
			}
			restarts := map[string]bool{}
			for _, v := range selected {
				for _, service := range v.Install.Restart {
					restarts[service] = true
				}
			}
			if len(selected) == winnerScore && len(restarts) >= winnerRestarts {
				return
			}
			winnerScore, winnerRestarts = len(selected), len(restarts)
			winner = make(map[string]CandidateV2, len(selected))
			for k, v := range selected {
				winner[k] = v
			}
			return
		}
		name := names[i]
		for _, c := range options[name] {
			selected[name] = c
			search(i + 1)
			delete(selected, name)
		}
		if name != in.Request.Package {
			search(i + 1)
		}
	}
	// An eligible mynet-updater self-upgrade must run in its own standalone
	// transaction before other component upgrades (e.g., to ensure the latest
	// transaction guards and compatibility rules take effect), while still
	// enforcing full ValidateSetV2 compatibility with installed components.
	if in.Request.Package == "" && len(options["mynet-updater"]) > 0 && p.Health == "healthy" {
		for _, cand := range options["mynet-updater"] {
			set := make(map[string]PackageManifestV2, len(current))
			for k, v := range current {
				set[k] = v
			}
			set["mynet-updater"] = projectedManifest("mynet-updater", cand)
			if ValidateSetV2(set) == nil {
				winner = map[string]CandidateV2{"mynet-updater": cand}
				p.Warnings = append(p.Warnings, "请先升级 mynet-updater 引导执行器，完成后再更新其余组件")
				break
			}
		}
	}
	if len(winner) == 0 {
		search(0)
	}
	if len(winner) == 0 {
		p.Strategy = "blocked"
		if in.Bundle != nil && in.Bundle.usable(in) {
			p.Strategy = "bundle"
			p.RequiresConfirmation = true
			p.RequiresPrivilege = true
		} else {
			p.Problems = append(p.Problems, "当前安装与可信候选无法组成可执行计划")
		}
		return finishPlan(p)
	}
	p.Strategy = "components"
	if p.Health == "corrupted" {
		p.Strategy = "repair"
	}
	p.RequiresConfirmation = true
	p.RequiresPrivilege = true
	for _, name := range sortedKeys(winner) {
		c := winner[name]
		p.Changes = append(p.Changes, ChangeV2{Package: name, From: in.Installed[name].Version, To: c.Version, BuildID: c.BuildID, SHA256: c.SHA256, ManifestSHA256: c.ManifestSHA256, URL: c.URL, SignatureRef: c.SignatureRef, Size: c.Size, UnpackedSize: c.UnpackedSize, Restart: c.Install.Restart})
		p.DownloadSize += c.Size
		p.PeakSpace += c.Size + c.UnpackedSize
	}
	return finishPlan(p)
}

func finishPlan(p PlanV2) PlanV2 {
	raw, _ := json.Marshal(p)
	sum := sha256.Sum256(raw)
	p.ID = hex.EncodeToString(sum[:])
	return p
}

type BundleBaselineV2 struct {
	Recommended map[string]CandidateV2
}

func (b BundleBaselineV2) compareVersions(local map[string]InstalledPackageV2) string {
	var ahead, behind bool
	compared := 0
	for name, c := range b.Recommended {
		inst, ok := local[name]
		if !ok {
			continue
		}
		cmp, err := CompareVersionsV2(inst.Version, c.Version)
		if err != nil {
			return "unknown"
		}
		compared++
		ahead = ahead || cmp > 0
		behind = behind || cmp < 0
	}
	switch {
	case compared == 0:
		return "unknown"
	case ahead && behind:
		return "mixed"
	case ahead:
		return "ahead"
	case behind:
		return "behind"
	default:
		return "matched"
	}
}

func (b BundleBaselineV2) usable(in PlanInputV2) bool {
	if c, ok := b.Recommended["gnb"]; ok && retiredGNBArchive("gnb", c.SHA256) {
		return false
	}
	if in.Request.Package != "" {
		c, ok := b.Recommended[in.Request.Package]
		localReq := in.Installed[in.Request.Package]
		cmp, e := CompareVersionsV2(c.Version, localReq.Version)
		if !ok || e != nil || cmp <= 0 {
			return false
		}
	}
	for name, local := range in.Installed {
		c, ok := b.Recommended[name]
		if !ok {
			return false
		}
		cmp, e := CompareVersionsV2(c.Version, local.Version)
		if e != nil || cmp < 0 {
			return false
		}
	}
	return len(b.Recommended) > 0
}

// DecodePlanIndexesV2 projects the signed candidate records needed by the solver.
func DecodePlanIndexesV2(s IndexSnapshotV2, scopes []IndexScopeV2, in *PlanInputV2) error {
	in.Bundle = nil
	in.IndexDigests = map[string]string{}
	in.Candidates = map[string][]CandidateV2{}
	in.ExpiresAt = time.Time{}
	for _, scope := range scopes {
		raw, digest := s.Document(scope)
		if len(raw) == 0 {
			return fmt.Errorf("missing pinned index for %s", scope.Product)
		}
		var data struct {
			Candidates  []CandidateV2
			Recommended map[string]CandidateV2
			ExpiresAt   time.Time `json:"expires_at"`
		}
		if err := json.Unmarshal(raw, &data); err != nil {
			return err
		}
		in.IndexDigests[scope.Product] = digest
		if in.ExpiresAt.IsZero() || data.ExpiresAt.Before(in.ExpiresAt) {
			in.ExpiresAt = data.ExpiresAt
		}
		if LogicalPackagesV2[scope.Product] {
			in.Candidates[scope.Product] = data.Candidates
		} else {
			in.Bundle = &BundleBaselineV2{Recommended: data.Recommended}
		}
	}
	return nil
}

// CheckCurrent rechecks a plan snapshot after probing optional sources.
func (s IndexSnapshotV2) CheckCurrent(state string) error {
	trust, err := LoadIndexTrustV2(state)
	if err != nil {
		return err
	}
	return trust.checkPins(s, time.Now())
}

// CheckCandidateProjectionV2 compares the content of an independently verified
// package manifest with the selected package entry in the pinned release index.
func CheckCandidateProjectionV2(s IndexSnapshotV2, channel string, manifest *PackageManifestV2, archiveSHA, manifestSHA string) error {
	if manifest == nil {
		return fmt.Errorf("missing verified package manifest")
	}
	raw, _ := s.Document(IndexScopeV2{Product: manifest.Package, Channel: channel})
	var index struct{ Candidates []CandidateV2 }
	if err := json.Unmarshal(raw, &index); err != nil {
		return fmt.Errorf("%s: missing candidate index", manifest.Package)
	}
	for _, c := range index.Candidates {
		if c.BuildID != manifest.BuildID || c.Version != manifest.Version || c.SHA256 != archiveSHA || c.ManifestSHA256 != manifestSHA || c.Paused || c.Revoked {
			continue
		}
		if c.Target == manifest.Target && reflect.DeepEqual(c.Provides, manifest.Provides) && reflect.DeepEqual(c.Requires, manifest.Requires) && reflect.DeepEqual(c.Install, manifest.Install) {
			return nil
		}
		return fmt.Errorf("%s: manifest contract differs from signed index", manifest.Package)
	}
	return fmt.Errorf("%s: package absent from pinned index", manifest.Package)
}
