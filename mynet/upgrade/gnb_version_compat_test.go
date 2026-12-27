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
		{"1.6.9.10", "1.6.10.1", -1},
		{"1.6.9.1", "1.6.9.1", 0},
		{"1.6.9.1", "1.6.10", -1},
	}
	for _, tc := range cases {
		got, err := ComparePackageVersionsV2("gnb", tc.a, "bid-a", tc.b, "bid-b")
		if err != nil {
			t.Fatalf("ComparePackageVersionsV2(%q, %q) error: %v", tc.a, tc.b, err)
		}
		if got != tc.want {
			t.Fatalf("ComparePackageVersionsV2(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
		rev, err := ComparePackageVersionsV2("gnb", tc.b, "bid-b", tc.a, "bid-a")
		if err != nil || rev != -tc.want {
			t.Fatalf("reverse ComparePackageVersionsV2(%q, %q) = (%d, %v), want (%d, nil)", tc.b, tc.a, rev, err, -tc.want)
		}
	}
}

func TestGNBLegacyMisnamed1610Migration(t *testing.T) {
	legacy := "local-1-linux-amd64-4836db2b457f42e2"
	other := "future-upstream-1610-build"

	// Legacy misnamed 1.6.10 must upgrade cleanly to 1.6.9.1.
	got, err := ComparePackageVersionsV2("gnb", "1.6.9.1", "new-1691", "1.6.10", legacy)
	if err != nil || got != 1 {
		t.Fatalf("1.6.9.1 vs legacy 1.6.10 = (%d, %v), want (1, nil)", got, err)
	}

	// Non-allowlisted 1.6.10 must NEVER be downgraded to 1.6.9.1.
	got, err = ComparePackageVersionsV2("gnb", "1.6.9.1", "new-1691", "1.6.10", other)
	if err != nil || got != -1 {
		t.Fatalf("1.6.9.1 vs future 1.6.10 = (%d, %v), want (-1, nil)", got, err)
	}

	// Same legacy build checked against itself is equal (no loop).
	got, err = ComparePackageVersionsV2("gnb", "1.6.10", legacy, "1.6.10", legacy)
	if err != nil || got != 0 {
		t.Fatalf("legacy 1.6.10 vs itself = (%d, %v), want (0, nil)", got, err)
	}

	// Non-GNB package with the same build ID gets no special handling.
	got, err = ComparePackageVersionsV2("mynet-agent", "1.6.9.1", "new", "1.6.10", legacy)
	if err != nil || got != -1 {
		t.Fatalf("non-gnb must not apply legacy mapping, got (%d, %v)", got, err)
	}
}

func TestParsePackageVersionV2RejectsInvalid(t *testing.T) {
	validGNB := []string{"1.6.9", "1.6.9.1", "1.6.9.10", "1.6.10.1"}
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
