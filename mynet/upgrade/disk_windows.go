//go:build windows

package upgrade

// checkDiskSpace Windows 占位（桌面盘通常富余，不阻塞升级）。
func checkDiskSpace(_ string, _ int64) error {
	return nil
}
