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
