package utils

import (
	"crypto/md5"
	"fmt"
	"path/filepath"
	"runtime"
)

// MobileMapDir mirrors the host's private runtime directory, separate from the config.
func MobileMapDir(conf string) string {
	return mobileMapDir(runtime.GOOS, GetMyNetHome(), conf)
}

func mobileMapDir(platform, home, conf string) string {
	if conf == "" || !filepath.IsAbs(home) {
		return ""
	}
	run := filepath.Join(filepath.Dir(home), "run")
	switch platform {
	case "ios":
		return run
	case "android":
		// java.util.UUID.nameUUIDFromBytes(confDir.absolutePath.toByteArray()).
		id := md5.Sum([]byte(conf))
		id[6] = id[6]&15 | 0x30
		id[8] = id[8]&63 | 0x80
		return filepath.Join(run, "nodes", fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:]))
	}
	return ""
}
