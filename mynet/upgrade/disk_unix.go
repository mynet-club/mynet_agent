//go:build !windows

package upgrade

import (
	"fmt"
	"syscall"
)

// checkDiskSpace 预检目标目录所在文件系统可用空间，防止 OpenWrt overlay 或小盘写满变砖。
func checkDiskSpace(dir string, requiredBytes int64) error {
	if requiredBytes <= 0 {
		return nil
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return nil // 特殊虚拟文件系统无法 statfs 时不误杀
	}
	avail := uint64(st.Bavail) * uint64(st.Bsize)
	if avail < uint64(requiredBytes) {
		return fmt.Errorf("install: 目录 %s 可用空间不足（需 %d 字节，仅剩 %d 字节）", dir, requiredBytes, avail)
	}
	return nil
}
