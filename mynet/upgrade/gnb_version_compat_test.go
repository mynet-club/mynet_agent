package upgrade

import "testing"

func TestGNBFourPartVersionOrdering(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.6.9", "1.6.9.1", -1},
		{"1.6.9.2", "1.7.0-beta", -1},
		{"1.7.0-beta", "1.7.0", -1},
		{"1.7.0", "1.7.1-beta", -1},
		{"1.6.9.2", "1.7.0.1", -1},
		{"1.7.0-beta", "1.7.0.1", -1},
		{"1.7.0", "1.7.0.1", -1},
		{"1.7.0.1", "1.7.0.2", -1},
		{"1.6.9.1", "1.6.9.2", -1},
		{"1.6.9.9", "1.6.9.10", -1},
		{"1.6.9.10", "1.7.0.1", -1},
		{"1.6.9.1", "1.6.9.1", 0},
		{"1.6.9.1", "1.7.0", -1},
	}
	for _, tc := range cases {
		got, err := CompareVersionsV2(tc.a, tc.b)
		if err != nil {
			t.Fatalf("CompareVersionsV2(%q, %q) error: %v", tc.a, tc.b, err)
		}
		if got != tc.want {
			t.Fatalf("CompareVersionsV2(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
		rev, err := CompareVersionsV2(tc.b, tc.a)
		if err != nil || rev != -tc.want {
			t.Fatalf("reverse CompareVersionsV2(%q, %q) = (%d, %v), want (%d, nil)", tc.b, tc.a, rev, err, -tc.want)
		}
	}
}

func TestGNBRetiredArchiveSelection(t *testing.T) {
	target := PackageTargetV2{OS: "linux", Arch: "amd64", Libc: "glibc"}
	current := PackageManifestV2{Package: "gnb", Version: "1.6.9.2"}
	candidate := CandidateV2{Version: "1.7.0-beta", BuildID: "candidate", Channel: "beta", Target: target,
		SHA256: "0145332c48e63ea31807644d61a21be583ef389799dc602352cad9bb0f72ec95", Install: InstallDirectiveV2{MinUpdaterVersion: "1.0.0", Restart: []string{"gnb"}}}
	in := PlanInputV2{Request: PlanRequestV2{Package: "gnb", Channel: "beta"}, Target: target, UpdaterVersion: "1.1.5", IndexAvailable: true,
		Installed:  map[string]InstalledPackageV2{"gnb": {Version: current.Version, Manifest: &current}},
		Candidates: map[string][]CandidateV2{"gnb": {candidate}}}
	bundle := BundleBaselineV2{Recommended: map[string]CandidateV2{"gnb": candidate}}
	if plan := PlanUpgradeV2(in); len(plan.Changes) != 0 || bundle.usable(in) || retiredGNBArchive("mynet-agent", candidate.SHA256) {
		t.Fatalf("unexpected archive eligibility: %+v", plan)
	}
	candidate.SHA256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	in.Candidates["gnb"][0] = candidate
	bundle.Recommended["gnb"] = candidate
	if !bundle.usable(in) {
		t.Fatal("eligible bundle blocked")
	}
	if plan := PlanUpgradeV2(in); len(plan.Changes) != 1 || plan.Changes[0].To != candidate.Version || plan.Changes[0].Package != "gnb" {
		t.Fatalf("expected independent upgrade: %+v", plan)
	}
}

func TestParsePackageVersionV2RejectsInvalid(t *testing.T) {
	validGNB := []string{"1.6.9", "1.6.9.1", "1.6.9.10", "1.7.0.1"}
	for _, v := range validGNB {
		if _, err := ParsePackageVersionV2("gnb", v); err != nil {
			t.Fatalf("expected valid gnb version %q, got %v", v, err)
		}
	}
	invalidGNB := []string{"1.6", "1.6.9.01", "1.6.9.1.2", "1.6.9.a", "not-a-ver"}
	for _, v := range invalidGNB {
		if _, err := ParsePackageVersionV2("gnb", v); err == nil {
			t.Fatalf("expected invalid gnb version %q to be rejected", v)
		}
	}
	// Non-GNB packages still reject 4-part versions.
	if _, err := ParsePackageVersionV2("mynet-agent", "0.5.0.1"); err == nil {
		t.Fatalf("expected mynet-agent to reject 4-part version")
	}
}

func TestGNBBetaRCOrderAcrossProtocols(t *testing.T) {
	versions := []string{"1.6.9.2", "1.7.0-beta", "1.7.0-beta-rc.1", "1.7.0-beta-rc.2", "1.7.0-beta-rc.10", "1.7.0", "1.7.1-beta"}
	for i, a := range versions {
		for j, b := range versions {
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			old := CompareVersions(a, b)
			got, err := CompareVersionsV2(a, b)
			if old != want || got != want || err != nil {
				t.Fatalf("%s vs %s: legacy=%d v2=%d err=%v", a, b, old, got, err)
			}
		}
	}
}
