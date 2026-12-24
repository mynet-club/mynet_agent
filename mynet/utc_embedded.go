//go:build linux || darwin

package mynet

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"

	"github.com/mynet-club/mynet_agent/mynet/utc/endpoint"
	"github.com/mynet-club/mynet_agent/mynet/utc/enrollment"
	"github.com/mynet-club/mynet_agent/mynet/utc/provision"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

type EmbeddedUTC struct {
	ctx                        context.Context
	Account, Tenant, Node, Dir string
	Current                    func() bool
}
type UTCTarget struct{ ID, Name string }
type UTCSettings struct {
	Enabled bool
	Peer    string
	Targets []UTCTarget
}

var embeddedUTCChange sync.Mutex

func (m EmbeddedUTC) client() (*backClient, error) {
	c := LoadCredential()
	expected, e := utils.NodeRuntimePath(utils.NodeFormOnline, m.Node)
	if e != nil || m.Dir != expected || m.Tenant == "" || c == nil || (m.Account != "" && c.UserID != m.Account) || c.TenantID != m.Tenant || !m.Current() {
		return nil, provision.ErrAccount
	}
	client := newBackClientFor(c)
	client.ctx = m.ctx
	client.onRefresh = func(next *Credential) error {
		if !m.Current() {
			return provision.ErrAccount
		}
		return SaveCredential(next)
	}
	return client, nil
}
func (m EmbeddedUTC) cloud(c *backClient) provision.Client {
	return provision.Client{Context: m.ctx, Node: m.Node, Current: m.Current, Call: c.doJSON}
}

// LocalStatus is a read-only snapshot for hosts. It never contacts the cloud.
func (m EmbeddedUTC) LocalStatus() string {
	conf := filepath.Join(m.Dir, "utc", "utcd.conf")
	info, err := os.Lstat(conf)
	if os.IsNotExist(err) {
		return "disabled"
	}
	if err != nil || !info.Mode().IsRegular() {
		return "unavailable"
	}
	if !endpoint.EmbeddedEnabled(utils.GetMyNetHome(), conf) {
		return "paused"
	}
	return "configured"
}

func (m EmbeddedUTC) Settings() (UTCSettings, error) {
	var s UTCSettings
	c, err := m.client()
	if err != nil {
		return s, err
	}
	conf := filepath.Join(m.Dir, "utc", "utcd.conf")
	if cfg, e := endpoint.ParseConfig(conf); e == nil && len(cfg.Peers) == 1 {
		s.Peer = strconv.FormatUint(cfg.Peers[0].TransportID, 10)
		s.Enabled = endpoint.EmbeddedEnabled(utils.GetMyNetHome(), conf)
	}
	items, err := m.cloud(c).Acceleration()
	if err != nil {
		return s, err
	}
	nodes, err := allCloudNodes(c)
	if err != nil {
		return s, errors.New("无法获取当前帐号节点")
	}
	names := map[string]string{}
	for _, x := range nodes {
		row, _ := x.(map[string]any)
		if anyToStr(row["tenant_id"]) != m.Tenant {
			continue
		}
		id := anyToStr(row["node_id"])
		name := anyToStr(row["node_name"])
		if name == "" {
			name = anyToStr(row["name"])
		}
		names[id] = name
	}
	for _, item := range items {
		if name, ok := names[item.ID]; ok && item.ID != m.Node && item.Enabled {
			s.Targets = append(s.Targets, UTCTarget{ID: item.ID, Name: name})
		}
	}
	if !m.Current() {
		return UTCSettings{}, provision.ErrAccount
	}
	return s, nil
}

// UTCSettingsChange is captured by the host when the user selects a target.
type UTCSettingsChange struct {
	Tenant, Node, Peer, Account string
	Enabled                     bool
}

func (m EmbeddedUTC) ApplySettings(req UTCSettingsChange) error {
	if req.Account != m.Account || req.Node != m.Node || req.Tenant != m.Tenant || !m.Current() {
		return provision.ErrAccount
	}
	return m.Configure(req.Peer, req.Enabled)
}

// Configure is an explicit user action. It never changes a remote peer's switch.
func (m EmbeddedUTC) Configure(peer string, on bool) error {
	if !embeddedUTCChange.TryLock() {
		return errors.New("UTC 正在同步")
	}
	defer embeddedUTCChange.Unlock()
	c, err := m.client()
	if err != nil {
		return err
	}
	id, err := strconv.ParseUint(peer, 10, 64)
	if err != nil || id == 0 || peer == m.Node {
		return errors.New("请选择另一个在线节点")
	}
	dir := filepath.Join(m.Dir, "utc")
	state := endpoint.EmbeddedStateDir(m.Dir, m.Tenant)
	for _, p := range []string{dir, state} {
		if err = endpoint.EnsureEmbeddedDir(utils.GetMyNetHome(), p); err != nil {
			return errors.New("节点配置路径异常")
		}
	}
	conf := filepath.Join(dir, "utcd.conf")
	if prev, e := endpoint.ParseConfig(conf); e != nil {
		if _, statErr := os.Lstat(conf); !os.IsNotExist(statErr) {
			return errors.New("已有 UTC 配置无法校验")
		}
	} else if len(prev.Peers) != 1 || prev.Peers[0].TransportID != id || prev.StateDir != state {
		return errors.New("请先核对原有 UTC 配对")
	}
	if on {
		settings, e := m.Settings()
		if e != nil {
			return e
		}
		found := false
		for _, target := range settings.Targets {
			if target.ID == peer {
				found = true
			}
		}
		if !found {
			return errors.New("对端尚未启用 UTC")
		}
	}
	target, err := endpoint.NodeUDPTarget(m.Dir)
	if err != nil {
		return err
	}
	refsPath := filepath.Join(state, "utcd.refs")
	cloud := m.cloud(c)
	if !on {
		if err := cloud.SetEnabled(false); err != nil {
			return err
		}
		if !m.Current() {
			return provision.ErrAccount
		}
		return endpoint.WriteConfigAtomic(filepath.Join(dir, "paused"), "1\n")
	}
	cfg, err := cloud.Open(enrollment.FileIdentity{StateDir: state, Node: m.Node}, peer)
	if err != nil {
		return err
	}
	refs, err := endpoint.LoadRefs(refsPath)
	if err != nil || refs.StateDir != state {
		return errors.New("本机 UTC 引用不匹配")
	}
	if len(cfg.Peers) != 1 || cfg.Peers[0].ID != id {
		return errors.New("等待云端下发单对端配对，请稍后重试")
	}
	rendered, err := endpoint.RenderV3ControlConfig(refs, cfg.Edges, cfg.Pins, []endpoint.PeerSummary{{Name: cfg.Peers[0].Name, TransportID: id, UDPTarget: target}})
	if err != nil {
		return errors.New("UTC 配置校验失败")
	}
	if !m.Current() {
		return provision.ErrAccount
	}
	if err = endpoint.WriteConfigAtomic(conf, rendered); err != nil {
		return err
	}
	if !m.Current() {
		return provision.ErrAccount
	}
	if err = os.Remove(filepath.Join(dir, "paused")); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
