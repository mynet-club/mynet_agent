package main

import (
	"context"
	"strconv"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/utc/endpoint"
	"github.com/mynet-club/mynet_agent/mynet/utc/provision"
	"github.com/mynet-club/mynet_agent/mynetd/localapi"
	"github.com/mynet-club/mynet_agent/shared/logger"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// A bundle notification only triggers an authenticated read. Never register,
// enable, remove peers or override a local opt-out in the background.
func (m *utcManager) refreshApproved(parent context.Context, api *localapi.Server, node string) {
	if !canRefreshUTC(m.Status()) {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	client, ok := api.UTCClient(ctx, node, func() bool {
		form, current := utils.ActiveNodeInfo()
		return form == utils.NodeFormOnline && current == node
	})
	if !ok {
		return
	}
	cfg, err := client.Config()
	if err != nil {
		return
	}
	active, err := client.Acceleration()
	if err != nil {
		return
	}
	m.bundleMu.Lock()
	defer m.bundleMu.Unlock()
	intents, err := endpoint.LoadPairIntents(utils.GetMyNetHome())
	if err != nil {
		return
	}
	req, changed := approvedAdditions(m.Status(), cfg, active, intents)
	if changed && ctx.Err() == nil && client.Current() {
		if _, err := m.syncLocked(req); err != nil {
			logger.Warn("UTC 自动同步失败，等待下次配置通知")
		}
	}
}

func canRefreshUTC(st localapi.UTCLocalStatus) bool {
	return st.Enabled && st.Configured && st.RefsReady && st.Running && len(st.Peers) > 0
}

func approvedAdditions(st localapi.UTCLocalStatus, cfg provision.Topology, active []provision.Effective, intents *endpoint.PairIntentStore) (localapi.UTCSyncRequest, bool) {
	var req localapi.UTCSyncRequest
	if !canRefreshUTC(st) || intents == nil {
		return req, false
	}
	allowed := map[string]bool{}
	for _, row := range active {
		allowed[row.ID] = row.Enabled
	}
	if !allowed[cfg.Node] {
		return req, false
	}
	req.EdgeCandidates, req.EdgeCandidatePins = cfg.Edges, cfg.Pins
	old := map[uint64]bool{}
	for _, p := range st.Peers {
		old[p.TransportID] = true
		req.Peers = append(req.Peers, localapi.UTCSyncPeer{Name: p.Name, TransportID: p.TransportID, UDPBind: p.UDPBind, UDPTarget: p.UDPTarget})
	}
	for _, p := range cfg.Peers {
		if old[p.ID] {
			delete(old, p.ID)
			continue
		}
		if v, exists := intents.Get(p.ID); exists && !v.Enabled() {
			continue
		}
		if allowed[strconv.FormatUint(p.ID, 10)] {
			req.Peers = append(req.Peers, localapi.UTCSyncPeer{Name: p.Name, TransportID: p.ID})
		}
	}
	return req, len(old) == 0 && len(req.Peers) > len(st.Peers)
}
