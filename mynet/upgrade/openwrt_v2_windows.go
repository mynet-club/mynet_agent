//go:build windows

package upgrade

func preflightOpenWrtWriteV2(string, PackageTargetV2, int64, int64, string) error { return nil }
func finalizeOpenWrtV2(string, PackageTargetV2, ...string)                        {}

func IsOpenWrtV2() bool { return false }
