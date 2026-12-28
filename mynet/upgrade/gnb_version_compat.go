package upgrade

import "fmt"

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

// Old signed indexes can still advertise withdrawn archives. Exclude the
// exact bytes from new offers and imports, without reinterpreting installed
// versions or preventing a device from migrating to a newer signed package.
func retiredGNBArchive(pkg, digest string) bool {
	if pkg != "gnb" {
		return false
	}
	switch digest {
	case "0145332c48e63ea31807644d61a21be583ef389799dc602352cad9bb0f72ec95",
		"01a923f0a0a62d35092e07671516f8c26df9853a1b5700175b988377bcf7c286",
		"218bab25bd5e3d33ade30fb4a528755818aeae6a08653601378eb8a3c52c8f4a",
		"46e0d2d509d64da593618b1346d4dcf35a919964bb34f2caeed11400599eacb0",
		"592880623e2ee3c869d9de75be2b07871bc7a21d6947d16a720e418b4407bbf7",
		"692f211c4b3682c34632ebed1190eb88413f531f913eba2d087aac61b9f4f2f7",
		"7da4310db17baf956cf2fb68ac8f549640af9f3e34903b0d071dfe6dd1d43da0",
		"8625f82b12d40f528ed7bf2e0a99e6f06ee5258879992f120b49b4e6d027c6bd",
		"883662626e2fc679acf8358edeb22852f3e1eddf9e8cfd222fc8057fc0c8f890",
		"9b9d11b882a33cefa6ad72c196198139596b2452b7e0da46befd375ae1763de6",
		"aa24b818f57600f864f03a32d4bc9374f48acea9941b767472abed867e4f0adb":
		return true
	}
	return false
}
