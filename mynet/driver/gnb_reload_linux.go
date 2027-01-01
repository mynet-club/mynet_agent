//go:build !android

package driver

import (
	"os"
	"strconv"
	"strings"
)

func catchesHUP(pid int) bool {
	b, e := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if e != nil {
		return false
	}
	for _, s := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(s, "SigCgt:"); ok {
			mask, e := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return e == nil && mask&1 != 0
		}
	}
	return false
}
