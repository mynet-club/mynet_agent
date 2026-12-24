package upgrade

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPU12PlanSelectsCompatibleChanges(t *testing.T) {
	target := PackageTargetV2{OS: "linux", Arch: "amd64", Libc: "glibc"}
	dependency := func(r string, optional bool) map[string]map[string]any {
		return map[string]map[string]any{"gnb": {"optional": optional, "gnb_proto": map[string]any{"range": r, "features": []any{"p2_proxy"}}}}
	}
	agent := PackageManifestV2{Package: "mynet-agent", Version: "1.0.0", Requires: dependency(">=1.0.0,<2.0.0", false)}
	gnb := PackageManifestV2{Package: "gnb", Version: "1.0.0", Provides: map[string]ProvidedInterfaceV2{"gnb_proto": {Version: "1.0.0", Features: []string{"p2_proxy"}}}}
	gnbCandidate := func(version string) CandidateV2 {
		return CandidateV2{Version: version, BuildID: "gnb-" + version, Target: target, Channel: "stable", Install: InstallDirectiveV2{MinUpdaterVersion: "1.0.0", Restart: []string{"gnb"}}, Provides: map[string]ProvidedInterfaceV2{"gnb_proto": {Version: version, Features: []string{"p2_proxy"}}}}
	}
	agentCandidate := CandidateV2{Version: "2.0.0", BuildID: "agent-2.0.0", Target: target, Channel: "stable", Install: InstallDirectiveV2{MinUpdaterVersion: "1.0.0", Restart: []string{"mynetd"}}, Requires: dependency(">=2.0.0,<3.0.0", false)}
	in := PlanInputV2{Request: PlanRequestV2{Package: "gnb", Channel: "stable"}, Installed: map[string]InstalledPackageV2{"mynet-agent": {Version: agent.Version, Manifest: &agent}, "gnb": {Version: gnb.Version, Manifest: &gnb}}, Target: target, UpdaterVersion: "1.0.0", IndexAvailable: true, Candidates: map[string][]CandidateV2{
		"gnb": {gnbCandidate("2.0.0"), gnbCandidate("1.5.0")}, "mynet-agent": {agentCandidate},
	}}
	all := in
	all.Request.Package = ""
	if joint := PlanUpgradeV2(all); len(joint.Changes) != 2 {
		t.Fatalf("all should combine compatible upgrades: %+v", joint)
	}
	p := PlanUpgradeV2(in)
	if p.Strategy != "components" || p.Health != "healthy" || len(p.Changes) != 1 || p.Changes[0].To != "1.5.0" {
		t.Fatalf("expected compatible single change: %+v", p)
	}
	in.Candidates["gnb"][0], in.Candidates["gnb"][1] = in.Candidates["gnb"][1], in.Candidates["gnb"][0]
	if again := PlanUpgradeV2(in); again.ID != p.ID {
		t.Fatalf("unstable id: %s != %s", again.ID, p.ID)
	}
	in.Candidates["gnb"] = []CandidateV2{gnbCandidate("2.0.0")}
	if joint := PlanUpgradeV2(in); joint.Strategy != "components" || len(joint.Changes) != 2 {
		t.Fatalf("expected coordinated changes: %+v", joint)
	}
	delete(in.Candidates, "mynet-agent")
	if blocked := PlanUpgradeV2(in); blocked.Strategy != "blocked" || blocked.Availability != "updates_available" {
		t.Fatalf("expected blocked despite upgrade availability: %+v", blocked)
	}
	in.IndexAvailable = false
	in.Bundle = &BundleBaselineV2{Recommended: map[string]CandidateV2{"gnb": {Version: "0.9.0"}, "mynet-agent": {Version: "1.0.0"}}}
	if offline := PlanUpgradeV2(in); offline.Health != "healthy" || offline.Availability != "unknown" || offline.Baseline != "ahead" || len(offline.Changes) != 0 {
		t.Fatalf("unexpected offline plan: %+v", offline)
	}
	in.Installed["gnb"] = InstalledPackageV2{Version: gnb.Version, Problem: "gnb: bin/gnb_ctl integrity check failed"}
	if corrupted := PlanUpgradeV2(in); corrupted.Health != "corrupted" || !strings.Contains(strings.Join(corrupted.Problems, " "), "bin/gnb_ctl") {
		t.Fatalf("missing corruption detail: %+v", corrupted)
	}
}

func TestPU11OptionalDependencyIsCheckedWhenInstalled(t *testing.T) {
	var agent PackageManifestV2
	if err := json.Unmarshal([]byte(`{"requires":{"utc-client":{"optional":true,"utc_proto":{"range":">=2.0.0,<3.0.0"}}}}`), &agent); err != nil {
		t.Fatal(err)
	}
	set := map[string]PackageManifestV2{"mynet-agent": agent}
	if err := ValidateSetV2(set); err != nil {
		t.Fatal(err)
	}
	set["utc-client"] = PackageManifestV2{Provides: map[string]ProvidedInterfaceV2{"utc_proto": {Version: "1.0.0"}}}
	if err := ValidateSetV2(set); err == nil {
		t.Fatal("incompatible optional installation accepted")
	}
}

func TestPU12NativeShellsRouteToBundleOnly(t *testing.T) {
	target := PackageTargetV2{OS: "darwin", Arch: "arm64", Libc: "darwin"}
	agent := PackageManifestV2{Package: "mynet-agent", Version: "0.5.0-rc.14"}
	for _, shellPkg := range []string{"mynet-desktop", "mynet-tray", "luci-app-mynet"} {
		shellTarget := target
		if shellPkg == "luci-app-mynet" {
			shellTarget = PackageTargetV2{OS: "openwrt", Arch: "amd64", Libc: "musl", SDKSeries: "24.10"}
		}
		shell := PackageManifestV2{Package: shellPkg, Version: "0.5.0-rc.14"}
		cand := CandidateV2{
			Version: "0.5.0-rc.15", BuildID: shellPkg + "-rc15", Target: shellTarget, Channel: "beta",
			Install: InstallDirectiveV2{MinUpdaterVersion: "1.0.0"},
		}
		in := PlanInputV2{
			Request:        PlanRequestV2{Package: shellPkg, Channel: "beta"},
			Installed:      map[string]InstalledPackageV2{"mynet-agent": {Version: agent.Version, Manifest: &agent}, shellPkg: {Version: shell.Version, Manifest: &shell}},
			Target:         shellTarget,
			UpdaterVersion: "1.1.0",
			IndexAvailable: true,
			Candidates:     map[string][]CandidateV2{shellPkg: {cand}},
			Bundle: &BundleBaselineV2{Recommended: map[string]CandidateV2{
				"mynet-agent": {Version: "0.5.0-rc.15", BuildID: "agent-rc15", Target: shellTarget, Channel: "beta"},
				shellPkg:      cand,
			}},
		}
		p := PlanUpgradeV2(in)
		if p.Strategy != "bundle" || len(p.Changes) != 0 {
			t.Fatalf("%s must route to bundle without component changes, got %+v", shellPkg, p)
		}
	}
}

func TestRC15ToRC16VersionContinuityAndLuciSemVer(t *testing.T) {
	// 1. UpdaterVersionV2 must remain on its own >=1.0.0 version track, never stamped with 0.5.0-rc.x.
	updVer, err := ParseVersionV2(UpdaterVersionV2, false)
	if err != nil {
		t.Fatalf("parse UpdaterVersionV2: %v", err)
	}
	minUpd, _ := ParseVersionV2("1.0.0", false)
	if compareSemVerV2(updVer, minUpd) < 0 {
		t.Fatalf("UpdaterVersionV2 %s must satisfy min_updater_version 1.0.0", UpdaterVersionV2)
	}

	// 2. Native OpenWrt revision 2.2.0-r26121811 is a SemVer prerelease and sorts < 2.2.0.
	// Release mapping must therefore use 2.2.0 (not 2.2.0-r<N>) for V2 SemVer continuity.
	vLuciStable, _ := ParseVersionV2("2.2.0", false)
	vLuciRev, _ := ParseVersionV2("2.2.0-r26121811", false)
	if compareSemVerV2(vLuciRev, vLuciStable) >= 0 {
		t.Fatalf("expected SemVer 2.2.0-r26121811 < 2.2.0")
	}

	// 3. Upgrade from rc.15 installed state to rc.16 candidates on linux/amd64:
	//    - mynet-agent: 0.5.0-rc.15 -> 0.5.0-rc.16
	//    - mynet-updater: 1.1.0 -> UpdaterVersionV2
	//    - gnb: 1.6.9-rc.15 -> 1.6.9
	//    - utc-client: 1.3.0-rc.15 -> 1.3.0-rc.16
	//    - mynet-gui: 0.5.0-rc.15 (unchanged, must NOT be forced to update)
	target := PackageTargetV2{OS: "linux", Arch: "amd64", Libc: "glibc"}
	guiTarget := PackageTargetV2{OS: "any", Arch: "all", PlatformIndependent: true}
	agentReq := map[string]map[string]any{
		"gnb":        {"gnb_proto": map[string]any{"range": ">=1.6.0,<2.0.0", "features": []any{"p2_proxy"}}},
		"utc-client": {"optional": true, "utc_proto": map[string]any{"range": ">=2.0.0,<3.0.0"}},
	}
	guiReq := map[string]map[string]any{
		"mynet-agent": {"localapi": map[string]any{"range": ">=1.0.0,<2.0.0"}},
	}
	installed := map[string]InstalledPackageV2{
		"mynet-agent":   {Version: "0.5.0-rc.15", Manifest: &PackageManifestV2{Package: "mynet-agent", Version: "0.5.0-rc.15", Provides: map[string]ProvidedInterfaceV2{"localapi": {Version: "1.3.0"}}, Requires: agentReq}},
		"mynet-updater": {Version: "1.1.0", Manifest: &PackageManifestV2{Package: "mynet-updater", Version: "1.1.0"}},
		"gnb":           {Version: "1.6.9-rc.15", Manifest: &PackageManifestV2{Package: "gnb", Version: "1.6.9-rc.15", Provides: map[string]ProvidedInterfaceV2{"gnb_proto": {Version: "1.6.0", Features: []string{"p2_proxy"}}}}},
		"utc-client":    {Version: "1.3.0-rc.15", Manifest: &PackageManifestV2{Package: "utc-client", Version: "1.3.0-rc.15", Provides: map[string]ProvidedInterfaceV2{"utc_proto": {Version: "2.0.0"}}}},
		"mynet-gui":     {Version: "0.5.0-rc.15", Manifest: &PackageManifestV2{Package: "mynet-gui", Version: "0.5.0-rc.15", Requires: guiReq}},
	}
	rc16Cands := map[string][]CandidateV2{
		"mynet-agent":   {{Version: "0.5.0-rc.16", BuildID: "agent-rc16", Target: target, Channel: "beta", Install: InstallDirectiveV2{MinUpdaterVersion: "1.0.0"}, Provides: map[string]ProvidedInterfaceV2{"localapi": {Version: "1.3.0"}}, Requires: agentReq}},
		"mynet-updater": {{Version: UpdaterVersionV2, BuildID: "upd-111", Target: target, Channel: "beta", Install: InstallDirectiveV2{MinUpdaterVersion: "1.0.0"}}},
		"gnb":           {{Version: "1.6.9", BuildID: "gnb-169", Target: target, Channel: "beta", Install: InstallDirectiveV2{MinUpdaterVersion: "1.0.0"}, Provides: map[string]ProvidedInterfaceV2{"gnb_proto": {Version: "1.6.0", Features: []string{"p2_proxy"}}}}},
		"utc-client":    {{Version: "1.3.0-rc.16", BuildID: "utc-rc16", Target: target, Channel: "beta", Install: InstallDirectiveV2{MinUpdaterVersion: "1.0.0"}, Provides: map[string]ProvidedInterfaceV2{"utc_proto": {Version: "2.0.0"}}}},
		"mynet-gui":     {{Version: "0.5.0-rc.15", BuildID: "gui-rc15", Target: guiTarget, Channel: "beta", Install: InstallDirectiveV2{MinUpdaterVersion: "1.0.0"}, Requires: guiReq}},
	}
	rc16Bundle := &BundleBaselineV2{Recommended: map[string]CandidateV2{
		"mynet-agent":   rc16Cands["mynet-agent"][0],
		"mynet-updater": rc16Cands["mynet-updater"][0],
		"gnb":           rc16Cands["gnb"][0],
		"utc-client":    rc16Cands["utc-client"][0],
		"mynet-gui":     rc16Cands["mynet-gui"][0],
	}}
	// Per-component upgrades from rc.15 -> rc.16:
	for pkg, wantVer := range map[string]string{
		"mynet-agent": "0.5.0-rc.16",
		"gnb":         "1.6.9",
		"utc-client":  "1.3.0-rc.16",
	} {
		plan := PlanUpgradeV2(PlanInputV2{
			Request:        PlanRequestV2{Package: pkg, Channel: "beta"},
			Installed:      installed,
			Target:         target,
			UpdaterVersion: "1.1.0",
			IndexAvailable: true,
			Candidates:     rc16Cands,
			Bundle:         rc16Bundle,
		})
		if plan.Strategy != "components" || plan.Health != "healthy" || len(plan.Changes) != 1 || plan.Changes[0].Package != pkg || plan.Changes[0].To != wantVer {
			t.Fatalf("%s upgrade plan mismatch: %+v", pkg, plan)
		}
		if plan.Baseline != "behind" {
			t.Fatalf("expected rc.15 installed baseline=behind against rc.16 bundle, got %q", plan.Baseline)
		}
	}
	// Unchanged mynet-gui (0.5.0-rc.15) must report availability=current and zero changes.
	guiPlan := PlanUpgradeV2(PlanInputV2{
		Request:        PlanRequestV2{Package: "mynet-gui", Channel: "beta"},
		Installed:      installed,
		Target:         target,
		UpdaterVersion: "1.1.0",
		IndexAvailable: true,
		Candidates:     rc16Cands,
		Bundle:         rc16Bundle,
	})
	if guiPlan.Availability != "current" || len(guiPlan.Changes) != 0 {
		t.Fatalf("unchanged mynet-gui must not be scheduled for update, got %+v", guiPlan)
	}
	// Updater can upgrade independently, even with an available native bundle.
	updPlan := PlanUpgradeV2(PlanInputV2{
		Request:        PlanRequestV2{Package: "mynet-updater", Channel: "beta"},
		Installed:      installed,
		Target:         target,
		UpdaterVersion: "1.1.0",
		IndexAvailable: true,
		Candidates:     rc16Cands,
		Bundle:         rc16Bundle,
	})
	if updPlan.Strategy != "components" || len(updPlan.Changes) != 1 || updPlan.Changes[0].Package != "mynet-updater" || updPlan.Changes[0].To != UpdaterVersionV2 || len(updPlan.Changes[0].Restart) != 0 {
		t.Fatalf("mynet-updater 1.1.0 -> %s must update independently, got %+v", UpdaterVersionV2, updPlan)
	}

	onlyUpdater := PlanInputV2{
		Request: PlanRequestV2{Channel: "beta"}, Installed: installed, Target: target,
		UpdaterVersion: "1.1.0", IndexAvailable: true,
		Candidates: map[string][]CandidateV2{"mynet-updater": rc16Cands["mynet-updater"]},
	}
	if p := PlanUpgradeV2(onlyUpdater); p.Strategy != "components" || len(p.Changes) != 1 || p.Changes[0].Package != "mynet-updater" {
		t.Fatalf("all should find a standalone updater without a bundle: %+v", p)
	}
	onlyUpdater.UpdaterVersion = "0.9.0"
	if p := PlanUpgradeV2(onlyUpdater); p.Strategy != "blocked" || len(p.Changes) != 0 {
		t.Fatalf("minimum updater requirement ignored: %+v", p)
	}

	// 4. On darwin/arm64 where gnb is already 1.6.9, gnb must NOT be downgraded or re-updated.
	macTarget := PackageTargetV2{OS: "darwin", Arch: "arm64", Libc: "darwin"}
	macPlan := PlanUpgradeV2(PlanInputV2{
		Request: PlanRequestV2{Package: "gnb", Channel: "beta"},
		Installed: map[string]InstalledPackageV2{
			"gnb": {Version: "1.6.9", Manifest: &PackageManifestV2{Package: "gnb", Version: "1.6.9", Provides: map[string]ProvidedInterfaceV2{"gnb_proto": {Version: "1.6.0", Features: []string{"p2_proxy"}}}}},
		},
		Target:         macTarget,
		UpdaterVersion: "1.1.0",
		IndexAvailable: true,
		Candidates: map[string][]CandidateV2{
			"gnb": {{Version: "1.6.9", BuildID: "gnb-mac-169", Target: macTarget, Channel: "beta", Install: InstallDirectiveV2{MinUpdaterVersion: "1.0.0"}, Provides: map[string]ProvidedInterfaceV2{"gnb_proto": {Version: "1.6.0", Features: []string{"p2_proxy"}}}}},
		},
	})
	if macPlan.Availability != "current" || len(macPlan.Changes) != 0 {
		t.Fatalf("unchanged darwin/arm64 gnb 1.6.9 must not produce changes, got %+v", macPlan.Changes)
	}
}

func TestP69LocalAPI150CompatibilityAndJointUpgrade(t *testing.T) {
	target := PackageTargetV2{OS: "linux", Arch: "amd64", Libc: "glibc"}
	guiTarget := PackageTargetV2{OS: "any", Arch: "all", PlatformIndependent: true}
	agentReq := map[string]map[string]any{
		"gnb":        {"gnb_proto": map[string]any{"range": ">=1.6.0,<2.0.0", "features": []any{"p2_proxy"}}},
		"utc-client": {"optional": true, "utc_proto": map[string]any{"range": ">=2.0.0,<3.0.0"}},
	}
	oldGuiReq := map[string]map[string]any{
		"mynet-agent": {"localapi": map[string]any{"range": ">=1.0.0,<2.0.0"}},
	}
	newGuiReq := map[string]map[string]any{
		"mynet-agent": {"localapi": map[string]any{"range": ">=1.5.0,<2.0.0"}},
	}
	baseGNB := PackageManifestV2{Package: "gnb", Version: "1.6.9.2", Provides: map[string]ProvidedInterfaceV2{"gnb_proto": {Version: "1.6.0", Features: []string{"p2_proxy"}}}}
	baseUTC := PackageManifestV2{Package: "utc-client", Version: "1.3.0-rc.17", Provides: map[string]ProvidedInterfaceV2{"utc_proto": {Version: "2.0.0"}}}
	newAgentCand := CandidateV2{
		Version: "0.5.0-rc.17", BuildID: "agent-rc17", Target: target, Channel: "beta",
		Install:  InstallDirectiveV2{MinUpdaterVersion: "1.0.0", Restart: []string{"mynetd"}},
		Provides: map[string]ProvidedInterfaceV2{"localapi": {Version: "1.5.0"}},
		Requires: agentReq,
	}
	newGUICand := CandidateV2{
		Version: "0.5.0-rc.17", BuildID: "gui-rc17", Target: guiTarget, Channel: "beta",
		Install:  InstallDirectiveV2{MinUpdaterVersion: "1.0.0"},
		Requires: newGuiReq,
	}

	// 1. Old GUI (>=1.0.0,<2.0.0) stays compatible with new Agent (localapi 1.5.0).
	if err := ValidateSetV2(map[string]PackageManifestV2{
		"mynet-agent": projectedManifest("mynet-agent", newAgentCand),
		"mynet-gui":   {Package: "mynet-gui", Version: "0.5.0-rc.16.25", Requires: oldGuiReq},
		"gnb":         baseGNB,
		"utc-client":  baseUTC,
	}); err != nil {
		t.Fatalf("old GUI must remain compatible with localapi 1.5.0 agent: %v", err)
	}

	// 2. New GUI (>=1.5.0,<2.0.0) must NOT be planned alone onto old Agent (localapi 1.4.0).
	oldInstalled := map[string]InstalledPackageV2{
		"mynet-agent": {Version: "0.5.0-rc.16.24", Manifest: &PackageManifestV2{Package: "mynet-agent", Version: "0.5.0-rc.16.24", Provides: map[string]ProvidedInterfaceV2{"localapi": {Version: "1.4.0"}}, Requires: agentReq}},
		"mynet-gui":   {Version: "0.5.0-rc.16.25", Manifest: &PackageManifestV2{Package: "mynet-gui", Version: "0.5.0-rc.16.25", Requires: oldGuiReq}},
		"gnb":         {Version: baseGNB.Version, Manifest: &baseGNB},
		"utc-client":  {Version: baseUTC.Version, Manifest: &baseUTC},
	}
	guiOnly := PlanUpgradeV2(PlanInputV2{
		Request:        PlanRequestV2{Package: "mynet-gui", Channel: "beta"},
		Installed:      oldInstalled,
		Target:         target,
		UpdaterVersion: UpdaterVersionV2,
		IndexAvailable: true,
		Candidates:     map[string][]CandidateV2{"mynet-gui": {newGUICand}},
	})
	if guiOnly.Strategy != "blocked" || len(guiOnly.Changes) != 0 {
		t.Fatalf("new GUI must be blocked without localapi 1.5.0 agent, got %+v", guiOnly)
	}

	// 3. Joint upgrade selects compatible new Agent + new GUI in one transaction.
	joint := PlanUpgradeV2(PlanInputV2{
		Request:        PlanRequestV2{Package: "mynet-gui", Channel: "beta"},
		Installed:      oldInstalled,
		Target:         target,
		UpdaterVersion: UpdaterVersionV2,
		IndexAvailable: true,
		Candidates: map[string][]CandidateV2{
			"mynet-agent": {newAgentCand},
			"mynet-gui":   {newGUICand},
		},
	})
	if joint.Strategy != "components" || len(joint.Changes) != 2 {
		t.Fatalf("expected joint Agent+GUI upgrade (2 changes), got %+v", joint)
	}

	// 4. Upgrading Agent independently succeeds before GUI (Agent-first fallback).
	agentFirst := PlanUpgradeV2(PlanInputV2{
		Request:        PlanRequestV2{Package: "mynet-agent", Channel: "beta"},
		Installed:      oldInstalled,
		Target:         target,
		UpdaterVersion: UpdaterVersionV2,
		IndexAvailable: true,
		Candidates: map[string][]CandidateV2{
			"mynet-agent": {newAgentCand},
		},
	})
	if agentFirst.Strategy != "components" || len(agentFirst.Changes) != 1 || agentFirst.Changes[0].Package != "mynet-agent" {
		t.Fatalf("expected Agent-first upgrade (1 change), got %+v", agentFirst)
	}

	// 5. When Request.Package=="" and mynet-updater also has an upgrade,
	//    PlanUpgradeV2 must surface standalone mynet-updater first so larger
	//    multi-component sets cannot hide the required updater bootstrap.
	oldInstalledWithUpdater := map[string]InstalledPackageV2{}
	for k, v := range oldInstalled {
		oldInstalledWithUpdater[k] = v
	}
	oldInstalledWithUpdater["mynet-updater"] = InstalledPackageV2{
		Version:  "1.1.2",
		Manifest: &PackageManifestV2{Package: "mynet-updater", Version: "1.1.2"},
	}
	updaterCand := CandidateV2{
		Version: "1.1.4", BuildID: "upd-114", Target: target, Channel: "beta",
		Install: InstallDirectiveV2{MinUpdaterVersion: "1.0.0"},
	}
	allPlan := PlanUpgradeV2(PlanInputV2{
		Request:        PlanRequestV2{Channel: "beta"},
		Installed:      oldInstalledWithUpdater,
		Target:         target,
		UpdaterVersion: "1.1.2",
		IndexAvailable: true,
		Candidates: map[string][]CandidateV2{
			"mynet-updater": {updaterCand},
			"mynet-agent":   {newAgentCand},
			"mynet-gui":     {newGUICand},
		},
	})
	if allPlan.Strategy != "components" || len(allPlan.Changes) != 1 || allPlan.Changes[0].Package != "mynet-updater" || allPlan.Changes[0].To != "1.1.4" {
		t.Fatalf("expected standalone mynet-updater 1.1.4 first for all-request, got %+v", allPlan)
	}

	// 6. Incompatible standalone updater candidate must NOT bypass ValidateSetV2:
	//    pick the next compatible updater candidate, or fall back to search(0).
	incompatibleUpdater := CandidateV2{
		Version: "2.0.0", BuildID: "upd-200", Target: target, Channel: "beta",
		Install: InstallDirectiveV2{MinUpdaterVersion: "1.0.0"},
		Requires: map[string]map[string]any{
			"mynet-agent": {"localapi": map[string]any{"range": ">=2.0.0,<3.0.0"}},
		},
	}
	fallbackToCompatibleUpdater := PlanUpgradeV2(PlanInputV2{
		Request:        PlanRequestV2{Channel: "beta"},
		Installed:      oldInstalledWithUpdater,
		Target:         target,
		UpdaterVersion: "1.1.2",
		IndexAvailable: true,
		Candidates: map[string][]CandidateV2{
			"mynet-updater": {incompatibleUpdater, updaterCand},
			"mynet-agent":   {newAgentCand},
			"mynet-gui":     {newGUICand},
		},
	})
	if fallbackToCompatibleUpdater.Strategy != "components" || len(fallbackToCompatibleUpdater.Changes) != 1 || fallbackToCompatibleUpdater.Changes[0].Package != "mynet-updater" || fallbackToCompatibleUpdater.Changes[0].To != "1.1.4" {
		t.Fatalf("expected compatible updater 1.1.4 after rejecting incompatible 2.0.0, got %+v", fallbackToCompatibleUpdater)
	}

	fallbackToSearch := PlanUpgradeV2(PlanInputV2{
		Request:        PlanRequestV2{Channel: "beta"},
		Installed:      oldInstalledWithUpdater,
		Target:         target,
		UpdaterVersion: "1.1.2",
		IndexAvailable: true,
		Candidates: map[string][]CandidateV2{
			"mynet-updater": {incompatibleUpdater},
			"mynet-agent":   {newAgentCand},
			"mynet-gui":     {newGUICand},
		},
	})
	if fallbackToSearch.Strategy != "components" || len(fallbackToSearch.Changes) != 2 {
		t.Fatalf("expected fallback to compatible Agent+GUI plan when updater candidate is incompatible, got %+v", fallbackToSearch)
	}
	for _, ch := range fallbackToSearch.Changes {
		if ch.Package == "mynet-updater" {
			t.Fatalf("incompatible updater must not be selected: %+v", fallbackToSearch)
		}
	}
}
