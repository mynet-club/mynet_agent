//go:build linux || darwin

package mobilebridge

import (
	"github.com/mynet-club/mynet_agent/mynet"
	"github.com/mynet-club/mynet_agent/mynet/utc/session"
	"os"
	"path/filepath"
)

// GNB resolves the mobile app home with realpath. Keep the Agent spelling
// for its identity and state hashes. Only the home prefix may differ.
func AgentLaunchDir(home, dir string) string {
	if !filepath.IsAbs(home) || filepath.Clean(home) != home || filepath.Clean(dir) != dir {
		return dir
	}
	root, err := filepath.EvalSymlinks(home)
	if err != nil || root == home {
		return dir
	}
	rel, err := filepath.Rel(root, dir)
	if err != nil || rel != filepath.Join("conf", "online", filepath.Base(dir)) {
		return dir
	}
	candidate := filepath.Join(home, rel)
	canonical, err := filepath.EvalSymlinks(candidate)
	if err != nil || canonical != dir {
		return dir
	}
	a, e := os.Stat(candidate)
	b, f := os.Stat(dir)
	if e != nil || f != nil || !a.IsDir() || !os.SameFile(a, b) {
		return dir
	}
	return candidate
}

// UTC owns one generation across native reconnects. The caller retains the path buffer.
type UTC struct{ runtime mynet.EmbeddedRuntime }

func (u *UTC) Prepare(dir, boot string, managed, capable, android bool, path []byte) (int, uint64, bool) {
	if len(path) == 0 {
		return -1, 0, false
	}
	path[0] = 0
	prepare := u.runtime.Prepare
	if android {
		prepare = u.runtime.PrepareAndroid
	}
	plan, err := prepare(AgentLaunchDir(os.Getenv("MYNET_HOME"), dir), boot, managed, capable)
	if err != nil {
		return -1, 0, plan.History
	}
	if plan.Paused {
		return 2, 0, plan.History
	}
	if plan.Generation == 0 {
		return 0, 0, plan.History
	}
	if len(plan.ConfigPath) == 0 || len(plan.ConfigPath) >= len(path) {
		u.runtime.Stop(plan.Generation)
		return -1, 0, plan.History
	}
	copy(path, plan.ConfigPath+"\x00")
	return 1, plan.Generation, plan.History
}

func (u *UTC) Tick(gen uint64, running bool) (int, int) {
	result := u.runtime.Tick(gen, running)
	switch result.State {
	case session.Ready:
		return 1, result.Stage
	case session.Waiting:
		return 0, result.Stage
	default:
		return -1, result.Stage
	}
}
func (u *UTC) Stop(gen uint64) { u.runtime.Stop(gen) }
