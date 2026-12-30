//go:build !windows

package mynet

import "golang.org/x/sys/unix"

func diskUsedPercent(path string) float64 {
	var st unix.Statfs_t
	if unix.Statfs(path, &st) != nil || st.Blocks <= st.Bfree {
		return 0
	}
	used := float64(st.Blocks - st.Bfree)
	return round2(100 * used / (used + float64(st.Bavail)))
}
