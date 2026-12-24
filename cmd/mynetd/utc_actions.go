package main

import (
	"context"
	"errors"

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
	if err := h.m.SetPairIntentResult(peer, state, reason); err != nil {
		return errors.New("无法记录配对结果")
	}
	return nil
}
func (h utcActionHost) Disable() error {
	if !h.current() {
		return provision.ErrAccount
	}
	_, err := h.m.SetEnabled(false)
	if err != nil {
		return errors.New("无法停用本机 UTC 服务")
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
	if a.Operation == "enable" && m.Status().Configured {
		if _, err := m.SetEnabled(true); err != nil {
			return out, errors.New("无法开启本机 UTC 服务")
		}
		return provision.Outcome{Applied: true, Message: "本机 UTC 已开启"}, nil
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
	if err == nil && a.Operation == "enable" {
		if _, err = m.SetEnabled(true); err != nil {
			return out, errors.New("配置已同步，无法开启本机 UTC 服务")
		}
		out.Message = "配置已同步，本机 UTC 已开启"
	}
	return out, err
}
