package main

import (
	"context"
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
	ids := make([]uint64, 0, len(st.Peers))
	for _, p := range st.Peers {
		ids = append(ids, p.TransportID)
	}
	additions := cfg.ApprovedAdditions(ids, active, func(id uint64) bool {
		v, exists := intents.Get(id)
		return exists && !v.Enabled()
	})
	if len(additions) == 0 {
		return req, false
	}
	req.EdgeCandidates, req.EdgeCandidatePins = cfg.Edges, cfg.Pins
	for _, p := range st.Peers {
		req.Peers = append(req.Peers, localapi.UTCSyncPeer{Name: p.Name, TransportID: p.TransportID, UDPBind: p.UDPBind, UDPTarget: p.UDPTarget})
	}
	for _, p := range additions {
		req.Peers = append(req.Peers, localapi.UTCSyncPeer{Name: p.Name, TransportID: p.ID})
	}
	return req, true
}
