package nodehttp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/mynet-club/mynet_agent/shared/probe"
)

// Only the active generation's own node may receive policy. Never install
// commands from an unsigned WebSocket message or a cleartext remote relay.
func installProbe(dir, node, raw string, current func() bool) error {
	if dir == "" || len(raw) > 8192 || raw == "" {
		return nil
	}
	if _, err := os.Stat(filepath.Join(dir, "probe.enabled")); err != nil {
		return nil
	}
	id, err := strconv.ParseUint(node, 10, 64)
	if err != nil || id == 0 {
		return os.ErrInvalid
	}
	var policy probe.Policy
	if err = json.Unmarshal([]byte(raw), &policy); err != nil {
		return err
	}
	if excluded := utcOwnedPeers(dir); len(excluded) > 0 {
		policy.Pairs = slices.DeleteFunc(policy.Pairs, func(x probe.Pair) bool {
			return (x.A == id && excluded[strconv.FormatUint(x.B, 10)]) || (x.B == id && excluded[strconv.FormatUint(x.A, 10)])
		})
	}
	if !current() {
		return nil
	}
	return policy.Write(filepath.Join(dir, "probe.policy"), id, time.Now())
}
