package upgrade

import (
	"fmt"
	"strings"
)

// LegacyMisnamedGNB1610BuildIDs enumerates the exact 11 Beta builds published
// under the misnamed version "1.6.10" (actually upstream 1.6.9 + MyNet patch).
// Only these exact build IDs are treated as pre-1.6.9.1 during upgrade
// comparison so that a genuine future upstream 1.6.10 is never downgraded.
var LegacyMisnamedGNB1610BuildIDs = map[string]struct{}{
	"local-1-darwin-amd64-f81061ff87a9fbbb":  {},
	"local-1-darwin-arm64-b0a3b809e1abd355":  {},
	"local-1-linux-amd64-4836db2b457f42e2":   {},
	"local-1-linux-arm64-a3e160e204b6e653":   {},
	"local-1-openwrt-amd64-845acf3e7ec9027f": {},
	"local-1-openwrt-amd64-80099ef5065edf3e": {},
	"local-1-openwrt-amd64-b9b8227e7be24bbc": {},
	"local-1-openwrt-arm64-f71d918646974c5e": {},
	"local-1-openwrt-arm64-00bd9adbfe1f7c07": {},
	"local-1-openwrt-arm64-93a9d1ba4d86c77d": {},
	"local-1-windows-amd64-f86508115614d1b4": {},
}

// IsLegacyMisnamedGNB1610 reports whether (pkg, version, buildID) matches one
// of the exact misnamed Beta GNB 1.6.10 builds.
func IsLegacyMisnamedGNB1610(pkg, version, buildID string) bool {
	if pkg != "gnb" {
		return false
	}
	if strings.TrimPrefix(strings.TrimSpace(version), "v") != "1.6.10" {
		return false
	}
	_, ok := LegacyMisnamedGNB1610BuildIDs[strings.TrimSpace(buildID)]
	return ok
}

// ParsePackageVersionV2 validates a package version according to product rules:
//   - "gnb" follows <upstreamMajor>.<upstreamMinor>.<upstreamPatch>.<mynetRev>
//     (3-part upstream versions and 4-part MyNet revisions are both valid).
//   - All other packages must be strict SemVer 2.0.0.
func ParsePackageVersionV2(pkg, raw string) (SemVerV2, error) {
	if pkg == "gnb" {
		v, err := ParseVersionV2(raw, true)
		if err != nil {
			return SemVerV2{}, err
		}
		if v.Legacy && !v.HasFourth {
			return SemVerV2{}, fmt.Errorf("version: gnb 仅允许 3 段上游版本或 4 段 MyNet 修订版本: %q", raw)
		}
		return v, nil
	}
	return ParseVersionV2(raw, false)
}

// ComparePackageVersionsV2 compares two versions for pkg, treating only the
// explicitly allowlisted misnamed Beta GNB 1.6.10 builds as 1.6.9.0 during
// upgrade comparison. Any other 1.6.10 build retains its normal ordering.
func ComparePackageVersionsV2(pkg, aVer, aBuildID, bVer, bBuildID string) (int, error) {
	if IsLegacyMisnamedGNB1610(pkg, aVer, aBuildID) && IsLegacyMisnamedGNB1610(pkg, bVer, bBuildID) {
		return 0, nil
	}
	normA, normB := aVer, bVer
	if IsLegacyMisnamedGNB1610(pkg, aVer, aBuildID) {
		normA = "1.6.9.0"
	}
	if IsLegacyMisnamedGNB1610(pkg, bVer, bBuildID) {
		normB = "1.6.9.0"
	}
	return CompareVersionsV2(normA, normB)
}
