package main

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/utc/endpoint"
	"github.com/mynet-club/mynet_agent/mynet/utc/provision"
	"github.com/mynet-club/mynet_agent/mynetd/localapi"
	"github.com/mynet-club/mynet_agent/shared/logger"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// Only a genuinely absent managed config is eligible. Never replace a
// malformed file, explicit path, corrupt toggle or an explicit service opt-out.
func (m *utcManager) firstProjection() bool {
	if m.parent.Err() != nil || os.Getenv("MYNET_UTC_CONFIG") != "" || os.Getenv("MYNET_UTC_REFS") != "" || !utcFileExists(utcBinaryPath()) {
		return false
	}
	if _, err := os.Lstat(utcConfigPath()); !os.IsNotExist(err) {
		return false
	}
	if _, err := os.Lstat(m.statePath); os.IsNotExist(err) {
		return true
	}
	on, valid := m.loadIntent()
	return valid && on
}

func (m *utcManager) refreshApproved(parent context.Context, api *localapi.Server, node string) {
	if !canRefreshUTC(m.Status()) && !m.firstProjection() {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	client, ok := api.UTCClient(ctx, node, func() bool {
		form, current := utils.ActiveNodeInfo()
		return form == utils.NodeFormOnline && current == node
	})
	if ok {
		m.refreshClient(client)
	}
}

func (m *utcManager) refreshClient(client provision.Client) {
	cfg, err := client.Config()
	if err != nil || len(cfg.Peers) == 0 {
		return
	}
	active, err := client.Acceleration()
	if err != nil {
		return
	}
	if m.firstProjection() && !m.Status().RefsReady {
		// A registered transport is pinned to its original key. Never invent
		// another identity or register a device merely because a bundle changed.
		if !utcFileExists(filepath.Join(utcDirPath(), "client.key")) {
			return
		}
		if _, ok := initialRequest(cfg, active); !ok {
			return
		}
		if err := client.EnsureIdentity(utcActionHost{m, client.Node, client.Current}); err != nil {
			return
		}
		// Authorization may have changed during certificate issuance.
		cfg, err = client.Config()
		if err != nil {
			return
		}
		active, err = client.Acceleration()
		if err != nil {
			return
		}
	}
	m.bundleMu.Lock()
	defer m.bundleMu.Unlock()
	if !client.Current() || m.parent.Err() != nil {
		return
	}
	st := m.Status()
	if m.firstProjection() && st.RefsReady {
		req, ok := initialRequest(cfg, active)
		if !ok || !client.Current() {
			return
		}
		if _, err := m.syncLocked(req); err != nil {
			logger.Warn("UTC 首次同步配置失败")
			return
		}
		if !st.Enabled {
			if _, err := m.setEnabledLocked(true); err != nil {
				// No file existed before this serialized first projection.
				_ = os.Remove(utcConfigPath())
				logger.Warn("UTC 首次同步启动失败")
			}
		}
		return
	}
	intents, err := endpoint.LoadPairIntents(utils.GetMyNetHome())
	if err != nil {
		return
	}
	req, changed := approvedAdditions(st, cfg, active, intents)
	if changed && client.Current() {
		if _, err := m.syncLocked(req); err != nil {
			logger.Warn("UTC 自动同步失败，等待下次配置通知")
		}
	}
}

func initialRequest(cfg provision.Topology, active []provision.Effective) (localapi.UTCSyncRequest, bool) {
	var req localapi.UTCSyncRequest
	intents, err := endpoint.LoadPairIntents(utils.GetMyNetHome())
	if err != nil {
		return req, false
	}
	peers := cfg.ApprovedAdditions(nil, active, func(id uint64) bool {
		v, exists := intents.Get(id)
		return exists && !v.Enabled()
	})
	req.EdgeCandidates, req.EdgeCandidatePins = cfg.Edges, cfg.Pins
	for _, p := range peers {
		req.Peers = append(req.Peers, localapi.UTCSyncPeer{Name: p.Name, TransportID: p.ID})
	}
	return req, len(req.Peers) > 0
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
