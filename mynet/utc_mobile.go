//go:build linux || darwin

package mynet

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"

	"github.com/mynet-club/mynet_agent/mynet/utc/endpoint"
	"github.com/mynet-club/mynet_agent/mynet/utc/enrollment"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

type MobileUTC struct {
	Tenant, Node, Dir string
	Current           func() bool
}
type UTCTarget struct{ ID, Name string }
type UTCSettings struct {
	Enabled bool
	Peer    string
	Targets []UTCTarget
}
type utcCloudConfig struct {
	Transport string   `json:"transport_id"`
	Node      string   `json:"node_id"`
	Edges     []string `json:"edge_candidates"`
	Pins      []string `json:"edge_candidate_pins"`
	Peers     []struct {
		Name string
		ID   uint64 `json:"transport_id"`
	}
}
type utcEffective struct {
	ID      string `json:"transport_id"`
	Enabled bool   `json:"effective_enabled"`
}

var mobileUTCChange sync.Mutex
var errUTCAccount = errors.New("请登录当前在线节点所属的帐号")

func (m MobileUTC) client() (*backClient, error) {
	c := LoadCredential()
	expected, e := utils.NodeRuntimePath(utils.NodeFormOnline, m.Node)
	if e != nil || m.Dir != expected || m.Tenant == "" || c == nil || c.TenantID != m.Tenant || !m.Current() {
		return nil, errUTCAccount
	}
	return newBackClientFor(c), nil
}
func (m MobileUTC) request(c *backClient, method, path string, body, out any) error {
	if !m.Current() {
		return errUTCAccount
	}
	raw, code, err := c.doJSON(method, "/api/v1/utc/"+path, body)
	var env envelope
	if err != nil || json.Unmarshal(raw, &env) != nil || !env.Success {
		if code == 401 {
			return errUTCAccount
		}
		if code == 503 && path == "pair-requests" {
			return errors.New("云端节点尚未就绪，请稍后重试")
		}
		if code == 409 {
			return errors.New("UTC 身份或配对冲突，请核对原节点身份")
		}
		return fmt.Errorf("UTC 服务请求失败（HTTP %d）", code)
	}
	if out != nil && json.Unmarshal(env.Data, out) != nil {
		return errors.New("UTC 响应格式不匹配")
	}
	return nil
}

func (m MobileUTC) Settings() (UTCSettings, error) {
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
	var a struct{ Items []utcEffective }
	if err = m.request(c, "GET", "acceleration", nil, &a); err != nil {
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
	for _, item := range a.Items {
		if name, ok := names[item.ID]; ok && item.ID != m.Node && item.Enabled {
			s.Targets = append(s.Targets, UTCTarget{ID: item.ID, Name: name})
		}
	}
	return s, nil
}

// Configure is an explicit user action. It never changes a remote peer's switch.
func (m MobileUTC) Configure(peer string, on bool) error {
	if !mobileUTCChange.TryLock() {
		return errors.New("UTC 正在同步")
	}
	defer mobileUTCChange.Unlock()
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
	if on {
		if _, e := endpoint.LoadRefs(refsPath); e != nil {
			csr, e := enrollment.GenerateEnrollCSR(state, m.Node)
			if e != nil {
				return errors.New("本机 UTC 身份初始化失败")
			}
			var bundle struct {
				enrollment.UTCEnrollInstallRequest
				Transport string `json:"transport_id"`
				Node      string `json:"node_id"`
			}
			if e = m.request(c, "POST", "client-enroll", map[string]string{"node_id": m.Node, "csr_pem": csr}, &bundle); e != nil {
				return fmt.Errorf("注册身份：%w", e)
			}
			if !m.Current() || bundle.Transport != m.Node || bundle.Node != m.Node {
				return errUTCAccount
			}
			if e = enrollment.InstallEnrollBundle(refsPath, state, bundle.UTCEnrollInstallRequest); e != nil {
				return errors.New("UTC 证书或信任材料校验失败")
			}
		}
	}
	var effective utcEffective
	if err = m.request(c, "PUT", "acceleration/"+m.Node, map[string]bool{"enabled": on}, &effective); err != nil {
		return fmt.Errorf("加速开关：%w", err)
	}
	if !m.Current() || effective.ID != m.Node {
		return errUTCAccount
	}
	if effective.Enabled != on {
		return errors.New("云端未批准当前加速状态，请检查帐号权限与额度")
	}
	if !on {
		// Keep GNB history and configuration. Pausing a managed node is fail-closed.
		return endpoint.WriteConfigAtomic(filepath.Join(dir, "paused"), "1\n")
	}
	if err = m.request(c, "POST", "pair-requests", map[string]string{"transport_id": m.Node, "peer_transport_id": peer, "reason": "Android UTC 加速"}, nil); err != nil {
		return fmt.Errorf("配对：%w", err)
	}
	var cfg utcCloudConfig
	if err = m.request(c, "GET", "client-config?node_id="+m.Node, nil, &cfg); err != nil {
		return fmt.Errorf("同步拓扑：%w", err)
	}
	if cfg.Node != m.Node || cfg.Transport != m.Node || !m.Current() {
		return errUTCAccount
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
		return errUTCAccount
	}
	if err = endpoint.WriteConfigAtomic(conf, rendered); err != nil {
		return err
	}
	if err = os.Remove(filepath.Join(dir, "paused")); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
