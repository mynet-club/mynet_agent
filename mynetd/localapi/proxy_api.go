package localapi

// WebUI 本地配置 proxy：双控合并 + 执行器落地 + 回写云端。
//
//	GET  /api/v1/plugin/proxy  → effective + local/cloud + writeback 状态
//	POST /api/v1/plugin/proxy  → ApplyLocal → 执行器 plugin apply → 异步回写
//
// 回写失败不回滚本地（Dirty 保留），下次 POST 或重试任务再推。
//
// B2：本文件**不 import shared/config / mynet**——读写经 ProxyLoad/Save、
// 插件投影经 ProxySyncPlugin（组合根注入）。localapi 只做 HTTP 壳。

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// ProxyIntentLoader / Saver — 双控意图读写（注入，避免 localapi 碰配置文件格式）。
type ProxyIntentLoader func(dir string) (*domain.ProxyIntentState, error)
type ProxyIntentSaver func(dir string, st *domain.ProxyIntentState) error

var errProxyStoreNotReady = errors.New("proxy 状态读写未装配（组合根未注入）")

// ProxyWritebackFunc 把本地意图推到云端（node-face 签名 → gateway → 后端）。
// 返回云端新的 revision（>0）；失败返回 error，状态保持 Dirty。
type ProxyWritebackFunc func(policy domain.ProxyPolicy, revision int64) (cloudRevision int64, err error)

// ProxyConfDir 双控状态目录。由 mynetd 装配注入（通常为 conf/local 或 active source）。
// 空则用默认 conf/local。

func (s *Server) registerProxyRoutes() {
	s.mux.HandleFunc("/api/v1/smart-gateway/", s.withConfigMutation(s.handleSmartGateway))
	// POST 必须与 config/nodes 写面共用同一把 configMutation：
	// 本端点直调 s.Ops（不经 dispatch → 不触发 isContextMutation 的加锁），
	// 若不加锁就与 config/apply、LuCI 写、后台 stamp 并发改同一份
	// proxy_intent + 驱动投影 → 丢更新/半装（O7 并发护序）。
	// GET（读状态）不受影响：withConfigMutation 放行 GET/HEAD。
	s.mux.HandleFunc("/api/v1/plugin/proxy/gateway-dns", s.withConfigMutation(s.handleProxyGatewayDNS))
	s.mux.HandleFunc("/api/v1/plugin/proxy/sources", s.withConfigMutation(s.postProxySources))
	s.mux.HandleFunc("/api/v1/plugin/proxy", s.withConfigMutation(s.handlePluginProxy))
}

type proxyStatusBody struct {
	SourceACL *domain.SourceACL          `json:"source_acl,omitempty"`
	Effective *domain.StampedProxyPolicy `json:"effective,omitempty"`
	Local     *domain.StampedProxyPolicy `json:"local,omitempty"`
	Cloud     *domain.StampedProxyPolicy `json:"cloud,omitempty"`
	Status    domain.ProxyWriteback      `json:"status"`
	Describe  string                     `json:"describe"`
	// PluginExits 插件壳里实际生效的出口。intent 的 Exits 允许为空
	// （SyncPluginProxyFromPolicy 在 intent 空时保留插件已有值），
	// 界面据此显示「已在用哪些出口」，而不是误报「尚未选择」。
	ExitRuntime    map[string]any     `json:"exit_runtime,omitempty"`
	PluginExits    []domain.ProxyExit `json:"plugin_exits,omitempty"`
	PluginMaxExits int                `json:"plugin_max_exits,omitempty"`
}

func (s *Server) loadProxyState() (*domain.ProxyIntentState, string, error) {
	dir := s.cfg.ProxyConfDir
	if dir == "" {
		// 必须用 MYNET_HOME 下的绝对路径：守护进程 cwd 往往不是数据根，
		// 相对 conf/local 会 mkdir 失败（read-only / 错目录）。
		dir = utils.LocalConfDir()
	}
	if s.ProxyLoad == nil {
		return nil, dir, errProxyStoreNotReady
	}
	st, err := s.ProxyLoad(dir)
	return st, dir, err
}

func (s *Server) saveProxyState(dir string, st *domain.ProxyIntentState) error {
	if s.ProxySave == nil {
		return errProxyStoreNotReady
	}
	return s.ProxySave(dir, st)
}

func (s *Server) handlePluginProxy(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		st, _, err := s.loadProxyState()
		if err != nil {
			writeJSON(w, 500, map[string]any{"success": false, "message": err.Error()})
			return
		}
		body := proxyStatusBody{
			SourceACL: st.SourceACL,
			Effective: st.Effective(),
			Local:     st.Local,
			Cloud:     st.Cloud,
			Status:    st.Status,
			Describe:  st.Describe(),
		}
		// 读不到插件壳不算错误：没装插件时本来就没有出口可报。
		if s.ProxyPluginExits != nil {
			if exits, maxExits, xerr := s.ProxyPluginExits(); xerr == nil {
				body.PluginExits = exits
				body.PluginMaxExits = maxExits
			}
		}
		if s.Ops != nil && r.URL.Query().Get("runtime") == "1" {
			body.ExitRuntime, _ = s.opsJSON([]string{"proxy", "exits", "--json"})
		}
		writeJSON(w, 200, map[string]any{"success": true, "data": body})
	case http.MethodPost:
		s.postPluginProxy(w, r)
	default:
		writeJSON(w, 405, map[string]any{"success": false, "message": "GET|POST only"})
	}
}

func (s *Server) postPluginProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && s.BeginLegacyGatewayWrite != nil {
		release, err := s.BeginLegacyGatewayWrite()
		if err != nil {
			writeJSON(w, 409, map[string]any{"success": false, "message": err.Error()})
			return
		}
		defer release()
	}
	writeback := s.ProxyWriteback
	var current func() bool
	if s.CaptureProxyWriteback != nil {
		writeback, current = s.CaptureProxyWriteback()
	}
	stale := func() bool {
		if current == nil || current() {
			return false
		}
		writeJSON(w, http.StatusConflict, map[string]any{"success": false, "message": "节点已切换，请重新读取代理配置"})
		return true
	}
	var body struct {
		Policy               json.RawMessage `json:"policy"`
		AccelerationConsumer *string         `json:"acceleration_consumer_node_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, 400, map[string]any{"success": false, "message": "bad json"})
		return
	}
	var p domain.ProxyPolicy
	if err := json.Unmarshal(body.Policy, &p); err != nil {
		writeJSON(w, 400, map[string]any{"success": false, "message": "policy 非法: " + err.Error()})
		return
	}

	// Account-managed selections need current grants. A local-only router edit
	// without a cloud selection retains its independent policy semantics.
	if body.AccelerationConsumer != nil && len(p.Exits) > 0 && s.Ops != nil {
		if form, err := s.opsJSON([]string{"config", "form", "--json"}); err == nil && form["mode"] == "pc" {
			active := domain.RuntimeExits(p.Exits, false)
			if len(active) > 3 {
				writeJSON(w, 400, map[string]any{"success": false, "message": "PC 最多启用三个顺位"})
				return
			}
			for i, e := range active {
				if e.Order != i+1 {
					writeJSON(w, 400, map[string]any{"success": false, "message": "PC 顺位必须从 1 开始连续且不重复"})
					return
				}
			}
		}
	}
	if body.AccelerationConsumer != nil && len(p.Exits) > 0 {
		consumer := strings.TrimSpace(*body.AccelerationConsumer)
		if consumer == "" {
			writeJSON(w, 400, map[string]any{"success": false, "message": "请先选择本机配置"})
			return
		}
		auth, ok := s.requireConsumerAcceleration(w, r, "选择加速设备", consumer)
		if !ok || stale() {
			return
		}
		allowed := make(map[string]bool)
		for _, d := range auth.Data.Devices {
			if d.Selectable && (d.Bound == nil || *d.Bound) && d.NodeID != "" && d.NodeID != consumer {
				allowed[d.NodeID] = true
			}
		}
		for _, e := range p.Exits {
			if e.Enabled && !allowed[e.NodeID] {
				writeJSON(w, http.StatusForbidden, map[string]any{"success": false, "reason_code": "DEVICE_NOT_SELECTABLE", "message": "所选加速设备不可用或授权已变化，请重新选择"})
				return
			}
		}
	}
	st, dir, err := s.loadProxyState()
	if err != nil {
		writeJSON(w, 500, map[string]any{"success": false, "message": err.Error()})
		return
	}
	if st.SourceACL != nil && st.SourceACL.Enabled && p.IsClientLike() && (p.FullTunnel || p.DoHMode == "tunnel") {
		if form, err := s.opsJSON([]string{"config", "form", "--json"}); err == nil && form["mode"] == "gw" {
			writeJSON(w, 400, map[string]any{"success": false, "message": "请先停用来源控制，再启用全隧道或 DoH 强制隧道"})
			return
		}
	}
	now := time.Now()
	if err := st.ApplyLocal(p, now); err != nil {
		writeJSON(w, 400, map[string]any{"success": false, "message": err.Error()})
		return
	}

	// 执行器是另一个进程，必须先保存新意图，否则 proxy apply 读到上一版开关。
	if stale() {
		return
	}
	if err := s.saveProxyState(dir, st); err != nil {
		writeJSON(w, 500, map[string]any{"success": false, "message": err.Error()})
		return
	}

	// 双轨合一：策略写入后投影到 plugins/proxy.json
	if st.Local != nil && s.ProxySyncPlugin != nil {
		if err := s.ProxySyncPlugin(&st.Local.Policy); err != nil {
			writeJSON(w, 500, map[string]any{"success": false, "message": "策略已保存，插件投影失败: " + err.Error()})
			return
		}
	}

	// 1) 本地生效：执行器 plugin apply（mynetd 只派发，不自己动系统）
	if stale() {
		return
	}
	if s.Ops != nil {
		if _, err := s.Ops([]string{"plugin", "apply", "proxy"}); err != nil {
			// 本地生效失败也要留下状态（intent 已记），但要报出来
			if stale() {
				return
			}
			st.MarkWritebackFail(err, now)
			_ = s.saveProxyState(dir, st)
			writeJSON(w, 500, map[string]any{
				"success": false,
				"message": "本地生效失败: " + err.Error(),
				"data":    st.Describe(),
			})
			return
		}
	}

	// 1b) 刷周边：client 分流的 nft/ipset/ip rule/table 都在 `mynet apply` 里，写意图 +
	// 驱动投影之后必须补这一次，否则页面开关"看起来生效、周边没装"，要等下一次
	// bundle/reload 才落地（2026-10-11 实测的时通时断来源之一）。
	// ⚠️ 派发 `proxy apply`：开/关代理只该动它自己那套（fwmark 规则 + table 200 +
	// 打标集合），**不碰 OS 路由/防火墙/接口** —— 那是另一关注点，重刷多余且会惊动路由面。
	if stale() {
		return
	}
	if s.Ops != nil {
		if _, err := s.Ops([]string{"proxy", "apply"}); err != nil {
			if stale() {
				return
			}
			st.MarkWritebackFail(err, now)
			_ = s.saveProxyState(dir, st)
			writeJSON(w, 500, map[string]any{
				"success": false,
				"message": "周边刷新失败（intent 已记）: " + err.Error(),
				"data":    st.Describe(),
			})
			return
		}
	}
	if stale() {
		return
	}
	if s.OnGatewayDNSChanged != nil {
		s.OnGatewayDNSChanged()
	}

	// 2) 回写云端（失败不回滚）。LocalOnly = 仅本机 proxy，故意不推云端。
	if stale() {
		return
	}
	if writeback != nil && !p.LocalOnly {
		rev, err := writeback(st.Local.Policy, st.Local.Revision)
		if err != nil {
			if stale() {
				return
			}
			st.MarkWritebackFail(err, time.Now())
			_ = s.saveProxyState(dir, st)
			writeJSON(w, 200, map[string]any{
				"success": true,
				"message": "本地已生效；回写云端失败，已标 dirty",
				"data": proxyStatusBody{
					Effective: st.Effective(),
					Local:     st.Local,
					Cloud:     st.Cloud,
					Status:    st.Status,
					Describe:  st.Describe(),
				},
			})
			return
		}
		st.MarkWritebackOK(rev, time.Now())
	}

	if stale() {
		return
	}
	if err := s.saveProxyState(dir, st); err != nil {
		writeJSON(w, 500, map[string]any{"success": false, "message": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{
		"success": true,
		"message": "已生效",
		"data": proxyStatusBody{
			Effective: st.Effective(),
			Local:     st.Local,
			Cloud:     st.Cloud,
			Status:    st.Status,
			Describe:  st.Describe(),
		},
	})
}

// ApplyCloudIntent 云端 envelope 到达时合并出口许可（后覆盖先），返回是否该重投影。
// 读写经注入的 store，保持 localapi 不碰 shared/config。
// D1 收窄：云端只带许可（enabled + acl），落 Cloud 轨时投影为 server 角色策略。
func ApplyCloudIntent(load ProxyIntentLoader, save ProxyIntentSaver, dir string, p domain.ProxyPermission, revision int64) (needApply bool, st *domain.ProxyIntentState, err error) {
	st, err = load(dir)
	if err != nil {
		return false, nil, err
	}
	before := ""
	if eff := st.Effective(); eff != nil {
		before = string(eff.Source) + "#" + itoa64(eff.Revision)
	}
	if err := st.ApplyCloud(p.AsCloudPolicy(), revision, time.Now()); err != nil {
		return false, nil, err
	}
	after := ""
	if eff := st.Effective(); eff != nil {
		after = string(eff.Source) + "#" + itoa64(eff.Revision)
	}
	if err := save(dir, st); err != nil {
		return false, nil, err
	}
	return before != after, st, nil
}

func itoa64(v int64) string {
	return strconv.FormatInt(v, 10)
}

// Source ACL edits never enter plugin projection or the cloud writeback path.
func (s *Server) postProxySources(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && s.BeginLegacyGatewayWrite != nil {
		release, err := s.BeginLegacyGatewayWrite()
		if err != nil {
			writeJSON(w, 409, map[string]any{"success": false, "message": err.Error()})
			return
		}
		defer release()
	}
	reject := func(code int, msg string) { writeJSON(w, code, map[string]any{"success": false, "message": msg}) }
	if r.Method != http.MethodPost {
		reject(405, "POST only")
		return
	}
	var acl *domain.SourceACL
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&acl); err != nil || acl == nil || dec.Decode(new(any)) != io.EOF {
		reject(400, "来源规则格式无效")
		return
	}
	if err := acl.Validate(); err != nil {
		reject(400, err.Error())
		return
	}
	form, err := s.opsJSON([]string{"config", "form", "--json"})
	if err != nil || form["mode"] != "gw" || form["source_acl"] != true {
		reject(409, "需要已支持来源控制的 nftables 网关")
		return
	}
	st, dir, err := s.loadProxyState()
	if err != nil {
		reject(500, err.Error())
		return
	}
	active := st.Local != nil && st.Local.Policy.IsClientLike()
	if active && acl.Enabled && (st.Local.Policy.FullTunnel || st.Local.Policy.DoHMode == "tunnel") {
		reject(400, "请先关闭全隧道和 DoH 强制隧道")
		return
	}
	old := st.SourceACL
	st.SourceACL = acl
	if err := s.saveProxyState(dir, st); err != nil {
		reject(500, err.Error())
		return
	}
	if active {
		if _, err := s.Ops([]string{"proxy", "apply", "--sources"}); err != nil {
			// apply may have stamped a newer cloud revision. Only undo the source field.
			latest, _, loadErr := s.loadProxyState()
			if loadErr == nil {
				latest.SourceACL = old
				loadErr = s.saveProxyState(dir, latest)
			}
			if loadErr != nil {
				reject(500, "来源策略未生效，恢复原配置失败："+loadErr.Error())
				return
			}
			reject(409, "来源规则未生效，已恢复原配置："+err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]any{"success": true, "data": map[string]any{"applied": active}})
}

// handleProxyGatewayDNS 网关 DNS 接管配置与链路视图（B2：经 s.Ops 调执行器，不直碰底层文件）。
//
//	GET  /api/v1/plugin/proxy/gateway-dns → 返回 config + chain（dnsmasq[53] -> ...）
//	POST /api/v1/plugin/proxy/gateway-dns → 校验、落盘，若网关代理已启用则同步意图并触发 proxy apply
func (s *Server) handleProxyGatewayDNS(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && s.BeginLegacyGatewayWrite != nil {
		release, err := s.BeginLegacyGatewayWrite()
		if err != nil {
			writeJSON(w, 409, map[string]any{"success": false, "message": err.Error()})
			return
		}
		defer release()
	}
	reject := func(code int, msg string) { writeJSON(w, code, map[string]any{"success": false, "message": msg}) }
	switch r.Method {
	case http.MethodGet:
		data, err := s.opsJSON([]string{"dns", "gateway", "status", "--json"})
		if err != nil {
			reject(500, "读取网关 DNS 链路失败: "+err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"success": true, "data": data})
	case http.MethodPost:
		var cfg domain.GatewayDNSConfig
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil || dec.Decode(new(any)) != io.EOF {
			reject(400, "网关 DNS 配置格式无效")
			return
		}
		if err := cfg.Validate(); err != nil {
			reject(400, err.Error())
			return
		}
		argv := []string{
			"dns", "gateway", "set", "--json",
			"--mode", cfg.EffectiveMode(),
			"--upstream-mode", cfg.EffectiveUpstreamMode(),
			"--listen", cfg.EffectiveListenAddr(),
		}
		if len(cfg.DirectUpstreams) > 0 {
			argv = append(argv, "--direct", strings.Join(cfg.DirectUpstreams, ","))
		} else {
			argv = append(argv, "--clear-direct")
		}
		if len(cfg.CleanUpstreams) > 0 {
			argv = append(argv, "--clean", strings.Join(cfg.CleanUpstreams, ","))
		} else {
			argv = append(argv, "--clear-clean")
		}
		if len(cfg.UnifiedUpstreams) > 0 {
			argv = append(argv, "--unified", strings.Join(cfg.UnifiedUpstreams, ","))
		} else {
			argv = append(argv, "--clear-unified")
		}
		data, err := s.opsJSON(argv)
		if err != nil {
			reject(400, err.Error())
			return
		}
		applied := false
		if st, dir, lerr := s.loadProxyState(); lerr == nil && st != nil && st.Local != nil && st.Local.Policy.IsClientLike() {
			if form, ferr := s.opsJSON([]string{"config", "form", "--json"}); ferr == nil && form["mode"] == "gw" {
				if st.Local.Policy.DNS == nil {
					st.Local.Policy.DNS = &domain.ProxyDNS{}
				}
				copyCfg := cfg
				st.Local.Policy.DNS.Gateway = &copyCfg
				if serr := s.saveProxyState(dir, st); serr != nil {
					reject(500, "同步本地策略失败: "+serr.Error())
					return
				}
				if _, aerr := s.Ops([]string{"proxy", "apply"}); aerr != nil {
					reject(500, "网关 DNS 生效失败: "+aerr.Error())
					return
				}
				applied = true
			}
		}
		if s.OnGatewayDNSChanged != nil {
			s.OnGatewayDNSChanged()
		}
		data["applied"] = applied
		writeJSON(w, 200, map[string]any{"success": true, "data": data})
	default:
		reject(405, "GET|POST only")
	}
}
