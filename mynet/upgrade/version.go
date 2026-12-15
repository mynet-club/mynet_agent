package upgrade

import "github.com/mynet-club/mynet_agent/shared/releasepolicy"

// CompareVersions keeps the CLI and MCP on the same ordering, including rc.9 vs rc.10.
func CompareVersions(a, b string) int {
	return releasepolicy.CompareVersions(a, b)
}

// LatestOf 从一组 artifact 中挑出指定组件的最新版。
// 返回 nil 表示该组件不在集合里。
func LatestOf(all []Artifact, comp Component) *Artifact {
	var best *Artifact
	for i := range all {
		if all[i].Component != comp {
			continue
		}
		if best == nil || CompareVersions(all[i].Version, best.Version) > 0 {
			best = &all[i]
		}
	}
	return best
}
