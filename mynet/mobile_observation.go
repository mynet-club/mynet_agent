package mynet

import (
	"github.com/mynet-club/mynet_agent/mynet/driver/gnbmap"
	"github.com/mynet-club/mynet_agent/shared/utils"
	"path/filepath"
	"strconv"
	"time"
)

// MobileObservedIP prefers a fresh local index observation for this node.
func MobileObservedIP(node, conf, fallback string) string {
	if node != "" && conf != "" {
		if dir := utils.MobileMapDir(conf); dir != "" {
			if snap, err := gnbmap.Read(filepath.Join(dir, "gnb.map")); err == nil {
				if ip := indexObservation(snap, node, time.Now().Unix()); ip != "" {
					return ip
				}
			}
		}
	}
	return utils.PublicObservation(fallback)
}

func indexObservation(s gnbmap.Snapshot, id string, now int64) string {
	if s.LocalID == 0 || strconv.FormatUint(s.LocalID, 10) != id || int64(s.KeepAlive) < now-5 || int64(s.KeepAlive) > now+1 {
		return ""
	}
	for _, n := range s.Nodes {
		if n.ID == s.LocalID && n.Received4 >= now-90 && n.Received4 <= now+1 {
			return utils.PublicObservation(s.LocalEndpoint4.String())
		}
	}
	return ""
}
