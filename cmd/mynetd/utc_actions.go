package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/utc/endpoint"
	"github.com/mynet-club/mynet_agent/mynet/utc/enrollment"
	"github.com/mynet-club/mynet_agent/mynet/utc/provision"
	"github.com/mynet-club/mynet_agent/mynetd/localapi"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

type utcActionHost struct {
	m       *utcManager
	node    string
	current func() bool
}

func (h utcActionHost) Ready() (bool, error) {
	if !h.current() {
		return false, provision.ErrAccount
	}
	return h.m.Status().RefsReady, nil
}
func (h utcActionHost) CSR() (string, error) {
	if !h.current() {
		return "", provision.ErrAccount
	}
	return h.m.GenerateEnrollCSR(h.node)
}
func (h utcActionHost) Install(req enrollment.UTCEnrollInstallRequest) error {
	if !h.current() {
		return provision.ErrAccount
	}
	st, err := h.m.InstallEnrollBundle(req)
	if err != nil {
		return err
	}
	if !st.RefsReady {
		return errors.New("本机 UTC 引用未就绪")
	}
	return nil
}
func (h utcActionHost) Intent(peer uint64, on bool) error {
	if !h.current() {
		return provision.ErrAccount
	}
	if _, err := h.m.SetPairIntent(peer, on); err != nil {
		return errors.New("无法保存本机配对意图")
	}
	return nil
}
func (h utcActionHost) Result(peer uint64, state, reason string) error {
	if !h.current() {
		return provision.ErrAccount
	}
	if state == "" && reason == "" {
		h.m.pairMu.Lock()
		defer h.m.pairMu.Unlock()
		store, err := endpoint.LoadPairIntents(utils.GetMyNetHome())
		if err != nil {
			return errors.New("无法核对本机配对意图")
		}
		if intent, ok := store.Get(peer); ok && !intent.Enabled() && intent.Reason == provision.RevokePending(h.node) && h.current() {
			if _, err := store.SetResult(peer, "", "", time.Now().Unix()); err == nil {
				return nil
			}
		}
		return errors.New("无法确认本机撤销结果")
	}
	if err := h.m.SetPairIntentResult(peer, state, reason); err != nil {
		return errors.New("无法记录配对结果")
	}
	return nil
}

// Disable commits an authoritative empty topology. A manual toggle only
// pauses the runtime and deliberately retains its active configuration.
func (h utcActionHost) Disable() error {
	h.m.bundleMu.Lock()
	defer h.m.bundleMu.Unlock()
	if !h.current() {
		return provision.ErrAccount
	}
	if _, err := h.m.setEnabledLocked(false); err != nil {
		return errors.New("无法停用本机 UTC 服务")
	}
	// A v3 file needs a peer. Retire the active file without deleting the
	// previous projection, identity bundle, local intents or managed history.
	path := utcConfigPath()
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("无法核对待归档的 UTC 配置")
	}
	st := h.m.Status()
	if !st.Configured || !st.RefsReady {
		return errors.New("无法确认 UTC 配置归属，已停用并保留原文件")
	}
	if !h.current() {
		return provision.ErrAccount
	}
	dir, err := os.MkdirTemp(filepath.Dir(path), ".utc-retired-")
	if err != nil {
		return errors.New("无法创建 UTC 配置归档目录")
	}
	if err := os.Rename(path, filepath.Join(dir, "projection.conf")); err != nil {
		_ = os.Remove(dir)
		return errors.New("无法归档已撤销的 UTC 配置，请重新同步")
	}
	return nil
}

func (h utcActionHost) Apply(cfg provision.Topology) error {
	h.m.bundleMu.Lock()
	defer h.m.bundleMu.Unlock()
	if !h.current() || cfg.Node != h.node || cfg.Transport != h.node {
		return provision.ErrAccount
	}
	intents, err := endpoint.LoadPairIntents(utils.GetMyNetHome())
	if err != nil {
		return errors.New("无法核对本机配对意图")
	}
	old := map[uint64]localapi.UTCPeerState{}
	st := h.m.Status()
	for _, peer := range st.Peers {
		old[peer.TransportID] = peer
	}
	req := localapi.UTCSyncRequest{EdgeCandidates: cfg.Edges, EdgeCandidatePins: cfg.Pins}
	for _, peer := range cfg.Peers {
		if intent, ok := intents.Get(peer.ID); ok && !intent.Enabled() {
			continue
		}
		prev := old[peer.ID]
		req.Peers = append(req.Peers, localapi.UTCSyncPeer{Name: peer.Name, TransportID: peer.ID, UDPBind: prev.UDPBind, UDPTarget: prev.UDPTarget})
	}
	if len(req.Peers) == 0 {
		return errors.New("本机没有可启用的 UTC 对端")
	}
	if !h.current() {
		return provision.ErrAccount
	}
	if _, err = h.m.syncLocked(req); err != nil {
		return errors.New("本机 UTC 配置应用失败")
	}
	return nil
}

func (m *utcManager) runAction(ctx context.Context, s *localapi.Server, a provision.Action, mode *domain.ModeFile, pinned func() bool) (provision.Outcome, error) {
	var out provision.Outcome
	if mode == nil || mode.Mode != domain.ModeOnline || mode.Active.NodeID != a.Node {
		return out, provision.ErrAccount
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(m.parent, cancel)
	defer stop()
	active := func() bool {
		form, node := utils.ActiveNodeInfo()
		return pinned() && form == utils.NodeFormOnline && node == a.Node && ctx.Err() == nil
	}
	if !active() {
		return out, provision.ErrAccount
	}
	c, err := s.UTCActionClient(ctx, a.Node, mode.Active.TenantID, active)
	if err != nil {
		return out, err
	}
	host := utcActionHost{m, a.Node, c.Current}
	out, err = c.Execute(a, host)
	if err == nil && !c.Current() {
		return out, provision.ErrAccount
	}
	return out, err
}

func (h utcActionHost) Configured() bool {
	if !h.current() {
		return false
	}
	st := h.m.Status()
	if !st.Configured {
		return false
	}
	// A disabled service may still have the last rendered file on disk.
	intents, err := endpoint.LoadPairIntents(utils.GetMyNetHome())
	if err != nil {
		return false
	}
	for _, p := range st.Peers {
		if intent, ok := intents.Get(p.TransportID); ok && !intent.Enabled() {
			return false
		}
	}
	return true
}

func (h utcActionHost) Enable() error {
	if !h.current() {
		return provision.ErrAccount
	}
	if _, err := h.m.SetEnabled(true); err != nil {
		return errors.New("无法开启本机 UTC 服务")
	}
	return nil
}

func (h utcActionHost) PendingRevokes() ([]uint64, error) {
	if !h.current() {
		return nil, provision.ErrAccount
	}
	store, err := endpoint.LoadPairIntents(utils.GetMyNetHome())
	if err != nil {
		return nil, errors.New("无法核对本机配对意图")
	}
	var ids []uint64
	for _, intent := range store.List() {
		if !intent.Enabled() && intent.Reason == provision.RevokePending(h.node) {
			ids = append(ids, intent.PeerID)
		}
	}
	return ids, nil
}
