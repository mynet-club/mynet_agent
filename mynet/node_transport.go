package mynet

import (
	"github.com/mynet-club/mynet_agent/mynet/utc/endpoint"
	"github.com/mynet-club/mynet_agent/shared/utils"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// Scope the projection to the running node. Other configurations can share peer IDs.
func attachUTCTransport(st *NodeStatus) {
	dir := gnbProjectionDir(st.Home)
	if filepath.Base(dir) != st.NodeID {
		return
	}
	conf := filepath.Join(dir, "utc.conf")
	if run, err := utils.RunProjectionPath(st.NodeID); err == nil && run != "" {
		if _, err := os.Stat(filepath.Join(run, "gnb.map")); err == nil {
			if _, err := os.Stat(filepath.Join(run, "utc.conf")); err == nil {
				conf = filepath.Join(run, "utc.conf")
			}
		}
	}
	if _, err := os.Stat(conf); err != nil {
		return
	}
	dirs := endpoint.DiscoverUTCDStateDirs("", st.Home)
	if len(dirs) == 0 {
		return
	}
	now := uint64(time.Now().Unix())
	views, err := endpoint.BuildPairViews(dirs[0], conf, st.Home, now)
	if err != nil {
		return
	}
	markUTCTransport(st, views, now)
}

func markUTCTransport(st *NodeStatus, views []endpoint.PairView, now uint64) {
	active := make(map[string]bool)
	for _, v := range views {
		if strconv.FormatUint(v.LocalID, 10) == st.NodeID && v.Mode == 2 && v.State == endpoint.PairStateTCP && v.BridgeUp && v.LeaseValid && (v.ExpiresAt == 0 || v.ExpiresAt > now) {
			active[strconv.FormatUint(v.PeerID, 10)] = true
		}
	}
	for i := range st.Peers {
		p := &st.Peers[i]
		p.Transport = ""
		if !p.IsSelf && p.LocalNodeID == st.NodeID && active[p.NodeID] && (p.ConnectionStatus == "direct" || p.ConnectionStatus == "relay") {
			p.Transport = "utc_tcp"
		}
	}
}
