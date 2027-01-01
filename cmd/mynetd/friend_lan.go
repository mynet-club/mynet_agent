package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/mynetd/bundle"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/logger"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// Only renew the receipt actually loaded by the native driver and applied
// by the route executor. An old binary cannot assert support by downloading a bundle.
func (d *eventDispatcher) friendLANLoop(ctx context.Context, client *backClient, path string, wake <-chan struct{}) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-wake:
		case <-ticker.C:
		}
		if d.wantRunning != nil && !d.wantRunning() {
			continue
		}
		dir, err := utils.ActiveNodeRuntimeDir()
		if err != nil {
			continue
		}
		ready, err := os.ReadFile(filepath.Join(dir, "friend-lan.ready"))
		if err != nil {
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		env, err := domain.DecodeBundleEnvelope(raw)
		if err != nil || env.Node.ID != d.nodeID || env.Gnb == nil || env.Gnb.FriendLAN == nil {
			continue
		}
		policy := env.Gnb.FriendLAN
		if len(policy.Peers) == 0 || strings.TrimSpace(string(ready)) != policy.Stamp {
			continue
		}
		applied, err := os.ReadFile(filepath.Join(dir, "friend-lan.applied"))
		if err != nil || strings.TrimSpace(string(applied)) != policy.Stamp || !d.driverLikelyRunning() {
			continue
		}
		request, cancel := context.WithTimeout(ctx, 10*time.Second)
		stale, err := client.confirmFriendLAN(request, d.nodeID, dir, policy.Stamp, path)
		cancel()
		if err != nil {
			logger.Warn("好友局域网授权未续期", "err", err)
		}
		if stale && ctx.Err() == nil {
			d.Handle("bundle_changed", nil)
		}
	}
}

func (c *backClient) confirmFriendLAN(ctx context.Context, node, dir, stamp, snapshot string) (bool, error) {
	id := c.currentIdentity()
	if id == nil || id.nodeID != node || len(stamp) != 64 {
		return false, fmt.Errorf("invalid policy identity")
	}
	payload := map[string]string{"stamp": stamp}
	if friendLANHostReady(dir, stamp) {
		payload["host_routes"] = "1"
	}
	proofPath := snapshot + ".legacy-lan"
	proof, _ := os.ReadFile(proofPath)
	var old bundle.LegacyReceipt
	if json.Unmarshal(proof, &old) == nil && old.ValidFor(node) {
		payload["legacy_generation"] = old.Generation
		payload["legacy_checksum"] = old.Checksum
	}
	body, _ := json.Marshal(payload)
	ctx = context.WithValue(ctx, bundleSignerKey{}, id)
	started := time.Now()
	code, raw, err := c.do(ctx, http.MethodPost, "/api/v1/node/friend-lan", body)
	if err != nil {
		return false, err
	}
	c.idMu.RLock()
	defer c.idMu.RUnlock()
	if ctx.Err() != nil || !c.inScope() || c.id != id {
		return false, fmt.Errorf("identity changed")
	}
	path := filepath.Join(dir, "friend-lan.lease")
	if code == http.StatusConflict {
		if old, e := os.ReadFile(path); e == nil && strings.HasPrefix(string(old), stamp+" ") {
			_ = os.Remove(path)
		}
		return true, nil
	}
	deadline, ok := friendLANDeadline(raw, started, time.Now())
	if code != http.StatusOK || !ok {
		return false, fmt.Errorf("invalid lease response (HTTP %d)", code)
	}
	if payload["legacy_generation"] != "" {
		if latest, e := os.ReadFile(proofPath); e == nil && string(latest) == string(proof) {
			_ = os.Remove(proofPath)
		}
	}
	return false, bundle.WriteAtomic(path, []byte(fmt.Sprintf("%s %d\n", stamp, deadline)), 0600)
}

// A downgraded driver or CLI can replace the legacy receipt without updating
// the exact-host receipt. Require both for this generation and both roles.
func friendLANHostReady(dir, stamp string) bool {
	for _, role := range []string{"ready", "applied"} {
		base, err := os.Stat(filepath.Join(dir, "friend-lan."+role))
		if err != nil {
			return false
		}
		path := filepath.Join(dir, "friend-lan.host-"+role)
		info, err := os.Stat(path)
		if err != nil || info.ModTime().Before(base.ModTime()) {
			return false
		}
		raw, err := os.ReadFile(path)
		if err != nil || strings.TrimSpace(string(raw)) != stamp {
			return false
		}
	}
	return true
}

// Anchor the remaining server lifetime at request start, not response arrival.
// This charges the entire round trip and rounds down to GNB's whole seconds.
// Old servers provide only an absolute timestamp; retain their existing bound.
func friendLANDeadline(raw []byte, started, now time.Time) (int64, bool) {
	var r struct {
		Expires  int64  `json:"expires_at"`
		ServerMS *int64 `json:"server_time_ms"`
	}
	if json.Unmarshal(raw, &r) != nil || r.Expires <= 0 {
		return 0, false
	}
	end := r.Expires
	if r.ServerMS != nil {
		ms := *r.ServerMS
		if ms <= 0 || end <= ms/1000 || end > ms/1000+180 {
			return 0, false
		}
		remaining := (end-ms/1000)*1000 - ms%1000
		end = started.Add(time.Duration(remaining) * time.Millisecond).Unix()
	}
	return end, end > now.Unix() && end <= now.Unix()+180
}
