//go:build linux && !android

package mynet

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"

	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

type sgRequest struct {
	Base      uint64                `json:"base_revision"`
	Candidate *domain.GatewayIntent `json:"candidate"`
	Plan      string                `json:"plan_id"`
	ID        string                `json:"operation_id"`
	Device    string                `json:"device_id"`
	Target    string                `json:"target"`
}
type sgTrial struct {
	LegacyBaseline bool                 `json:"legacy_baseline,omitempty"`
	ID             string               `json:"operation_id"`
	Deadline       int64                `json:"deadline"`
	Plan           string               `json:"plan_id"`
	Candidate      domain.GatewayIntent `json:"candidate"`
	Phase          string               `json:"phase"`
}
type sgJournal struct {
	Projection     *sgProjection
	Version        int
	Revision       uint64
	Active         domain.GatewayIntent
	Trial          *sgTrial
	LastID, Result string
	RevertReason   string `json:"revert_reason,omitempty"`
}
type sgContext struct {
	base       sgBaseline
	dir, scope string
	lans       []string
	devices    []domain.GatewayDevice
	exits      []domain.ProxyExit
	auth       map[string]bool
	now        int64
	state      sgJournal
}
type sgEffective struct {
	Policy   domain.GatewayAccessPolicy `json:"policy"`
	Source   string                     `json:"source"`
	Verified bool                       `json:"verified"`
}

func sgHash(v any) string { b, _ := json.Marshal(v); return fmt.Sprintf("%x", sha256.Sum256(b)) }
func (c *sgContext) effective(g domain.GatewayIntent) map[string]sgEffective {
	out := map[string]sgEffective{}
	for _, d := range c.devices {
		p, via := g.Policy(d.DeviceID)
		out[d.DeviceID] = sgEffective{p, via, d.Verified && !d.Conflict && d.ValidUntil > c.now}
	}
	return out
}
func (c *sgContext) fingerprint(g domain.GatewayIntent) string {
	// Only entries that can change a route, binding or trial evidence
	// belong to the plan. ARP churn on unrelated neighbours is not drift.
	assigned := map[string]bool{}
	for _, plan := range []domain.GatewayIntent{c.state.Active, g} {
		for _, a := range plan.Assignments {
			assigned[a.DeviceID] = true
		}
	}
	var devices []string
	for _, d := range c.devices {
		if !d.Verified && !d.Conflict && !assigned[d.DeviceID] &&
			!sgStrictSource(sgPolicy(c.state.Active, d.DeviceID)) && !sgStrictSource(sgPolicy(g, d.DeviceID)) {
			continue
		}
		devices = append(devices, d.DeviceID+"/"+d.BindingEpoch+fmt.Sprint(d.Verified, d.Conflict))
	}
	sort.Strings(devices)
	return sgHash([]any{c.scope, c.state.Revision, c.state.LastID, g, c.lans, devices, c.exits, c.base.Digest})
}
func (c *sgContext) save() error {
	return smartWrite(filepath.Join(c.dir, "gateway-intent-v1.json"), c.state)
}
func (c *sgContext) inspect(g domain.GatewayIntent) (map[string]any, error) {
	if e := c.preflight(g); e != nil {
		return nil, e
	}
	if e := g.Validate(c.auth); e != nil {
		return nil, e
	}
	if len(c.lans) == 0 && g.Enabled {
		return nil, errors.New("未识别可管理的局域网入口")
	}
	rp, _, e := c.compile(g)
	if e != nil {
		return nil, e
	}
	if !c.base.Client {
		if e = c.projection(rp.ConfDir, g.Enabled, false); e != nil {
			return nil, e
		}
	}
	return c.preview(g), nil
}
func (c *sgContext) preview(g domain.GatewayIntent) map[string]any {
	changed, impact, w := c.impact(g)
	return map[string]any{"plan_id": c.fingerprint(g), "affected": changed, "effective": c.effective(g), "warnings": w, "impact": impact}
}

type sgExecutor interface {
	verification() sgVerification
	apply(domain.GatewayIntent, bool) error
	verify(domain.GatewayIntent) error
	inspect(domain.GatewayIntent) (map[string]any, error)
	fingerprint(domain.GatewayIntent) string
}

func (c *sgContext) rollback(ex sgExecutor) error {
	return c.rollbackWithReason(ex, "已撤销试用并恢复原设置")
}
func (c *sgContext) rollbackWithReason(ex sgExecutor, reason string) error {
	t := c.state.Trial
	if t == nil {
		return nil
	}
	if t.Phase != "recovering" || c.state.RevertReason == "" {
		c.state.RevertReason = reason
	}
	t.Phase = "recovering"
	if e := c.save(); e != nil {
		return e
	}
	if e := ex.apply(c.state.Active, true); e != nil {
		return fmt.Errorf("RECOVERY_REQUIRED: %w", e)
	}
	c.state.LastID = t.ID
	c.state.Result = "reverted"
	c.state.Trial = nil
	return c.save()
}
func (c *sgContext) handle(op string, r sgRequest) (any, error) {
	return c.execute(c, op, r)
}
func (c *sgContext) execute(ex sgExecutor, op string, r sgRequest) (any, error) {
	j := &c.state
	t := j.Trial
	if !sgRead(op) && t != nil && (op == "startup" || t.Deadline <= c.now || t.Phase != "pending") {
		reason := "试用未完成，已恢复原设置"
		if op == "startup" {
			reason = "服务重启，已恢复原设置"
		} else if t.Deadline <= c.now {
			reason = "试用超时，已恢复原设置"
		}
		if err := c.rollbackWithReason(ex, reason); err != nil {
			return nil, err
		}
		t = nil
	}
	current := j.Active
	if t != nil {
		current = t.Candidate
	}
	switch op {
	case "startup", "reconcile", "restore":
		if t == nil && j.Revision > 0 && (c.base.Migration == "blocked" || c.base.Migration == "legacy") {
			return nil, errors.New("RECOVERY_REQUIRED：" + c.base.Message)
		}
		if t == nil && j.Revision == 0 && c.base.Migration != "" && c.base.Migration != "fresh" {
			return nil, nil
		}
		if t != nil && ex.fingerprint(current) != t.Plan {
			return nil, c.rollbackWithReason(ex, "设备绑定、授权或配置发生变化，已恢复原设置")
		}
		return nil, ex.apply(current, op != "reconcile")
	case "state", "devices", "dns/check":
		health, err := LoadSmartDNSStatus()
		out := map[string]any{"revision": j.Revision, "intent": current, "lans": c.lans, "devices": c.devices, "exits": c.exits, "effective": c.effective(current), "dns_status": health, "trial": t, "result": j.Result}
		out["gateway"] = c.gatewayStatus(err == nil && health.Ready)
		out["verification"] = c.verification()
		if t != nil {
			out["remaining_seconds"] = max(int64(0), t.Deadline-c.now)
		}
		if op == "dns/check" {
			pref := current.DNS
			if r.Candidate != nil {
				pref = r.Candidate.DNS
			}
			probe := SmartDNSPlan{Generation: 1, Listen: "0.0.0.0:15353", ProtectedListen: "0.0.0.0:15354", Local: pref.Local, Trusted: pref.Trusted, PrivateDomains: pref.PrivateDomains}
			if e := probe.Validate(); e != nil {
				return nil, e
			}
			out["quality"] = ProbeSmartDNSQuality(context.Background(), probe)
		}
		if err != nil {
			out["warning"] = "DNS 保护尚未就绪"
		}
		if b, e := os.ReadFile(c.warningPath()); e == nil && len(b) > 0 {
			out["warning"] = string(b)
		}
		return out, nil
	case "explain":
		if r.Candidate != nil {
			if r.Base != j.Revision || t != nil {
				return nil, errors.New("REVISION_CONFLICT")
			}
			if _, e := ex.inspect(*r.Candidate); e != nil {
				return nil, e
			}
			current = *r.Candidate
		}
		item, ok := c.effective(current)[r.Device]
		if !ok || len(r.Target) > 253 || r.Target == "" {
			return nil, errors.New("请选择已发现的设备并输入目标域名或 IP")
		}
		return sgExplain(item, r.Target, current.Enabled), nil
	case "plan", "trial":
		if t != nil || r.Base != j.Revision || r.Candidate == nil {
			return nil, errors.New("REVISION_CONFLICT，请刷新网关状态")
		}
		plan, e := ex.inspect(*r.Candidate)
		if e != nil || op == "plan" {
			return plan, e
		}
		if r.Plan != plan["plan_id"] {
			return nil, errors.New("配置或设备绑定已变化，请重新预览")
		}
		var nonce [16]byte
		if _, e = rand.Read(nonce[:]); e != nil {
			return nil, e
		}
		j.RevertReason = ""
		j.Trial = &sgTrial{LegacyBaseline: j.Revision == 0 && c.base.Migration == "compatible", ID: hex.EncodeToString(nonce[:]), Deadline: c.now + 60, Plan: r.Plan, Candidate: *r.Candidate, Phase: "applying"}
		if e = c.save(); e != nil {
			return nil, e
		}
		if e = ex.apply(*r.Candidate, true); e != nil {
			return nil, errors.Join(e, c.rollbackWithReason(ex, "试用方案未能生效，已恢复原设置"))
		}
		j.Trial.Phase = "pending"
		if e = c.save(); e != nil {
			return nil, errors.Join(e, c.rollbackWithReason(ex, "试用方案未能生效，已恢复原设置"))
		}
		return j.Trial, nil
	case "confirm", "revert":
		if r.ID != "" && t == nil && r.ID == j.LastID && ((op == "confirm" && j.Result == "confirmed") || (op == "revert" && j.Result == "reverted")) {
			return map[string]any{"result": j.Result}, nil
		}
		if r.ID == "" || t == nil || r.ID != t.ID {
			return nil, errors.New("TRIAL_EXPIRED")
		}
		if op == "revert" {
			return nil, c.rollback(ex)
		}
		if ex.fingerprint(current) != t.Plan {
			return nil, errors.Join(errors.New("试用期间来源或授权发生变化"), c.rollbackWithReason(ex, "设备绑定、授权或配置发生变化，已恢复原设置"))
		}
		if e := ex.verify(current); e != nil {
			return nil, errors.Join(e, c.rollbackWithReason(ex, "试用方案未能生效，已恢复原设置"))
		}
		if v := ex.verification(); v.Status != "verified" {
			return nil, errors.New(v.Message)
		}
		previous := *j
		j.Revision++
		j.Active = current
		j.LastID = t.ID
		j.Result = "confirmed"
		j.Trial = nil
		if e := c.save(); e != nil {
			*j = previous
			return nil, errors.Join(e, c.rollbackWithReason(ex, "试用方案未能生效，已恢复原设置"))
		}
		return map[string]any{"revision": j.Revision}, nil
	}
	return nil, errors.New("未知网关操作")
}
func sgExplain(item sgEffective, target string, enabled bool) map[string]any {
	p := item.Policy
	target = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(target), "."))
	reason := "按全局地区分流规则判断"
	hit := false
	ip, _ := netip.ParseAddr(target)
	for _, s := range p.Targets {
		prefix, e := netip.ParsePrefix(s)
		if s == target || (!ip.IsValid() && strings.HasSuffix(target, "."+s)) || (e == nil && prefix.Contains(ip)) {
			hit = true
			break
		}
	}
	switch {
	case !enabled:
		reason = "设备分流未开启"
	case !item.Verified:
		reason = "设备身份未确认"
	case p.Scope == "deny":
		reason = "禁止转发"
	case p.Scope == "local" || p.Scope == "only_list" && !hit || p.Scope == "except_list" && hit:
		reason = "本地线路"
	case p.Scope != "smart":
		reason = "自动选择出口"
		if p.Exit.Mode == "fixed" {
			reason = "固定出口 " + p.Exit.NodeID
		}
	}
	return map[string]any{"policy": p, "source": item.Source, "reason": reason + "（预测，未实测）", "hit": hit}
}
func (c *sgContext) warningPath() string {
	return filepath.Join(utils.RunRoot(), "gateway-warning-"+sgHash(c.scope)[:16])
}
func runSmartGateway(op string, r sgRequest) (any, error) {
	mode, e := runtimeModeForOS("linux")
	if e != nil || mode != "gw" {
		return nil, errors.New("仅网关模式可用")
	}
	form, id := utils.ActiveNodeInfo()
	if id == "" {
		return nil, errors.New("请先启用网关节点")
	}
	dir, e := utils.NodeRuntimePath(form, id)
	if e != nil {
		return nil, e
	}
	if e = os.MkdirAll(utils.RunRoot(), 0700); e != nil {
		return nil, e
	}
	lock, e := os.OpenFile(filepath.Join(utils.RunRoot(), "smart-gateway.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	defer lock.Close()
	kind := syscall.LOCK_EX
	if sgRead(op) && op != "plan" && !(op == "explain" && r.Candidate != nil) {
		kind = syscall.LOCK_SH
	}
	// State polls often overlap the automatic rollback. Wait briefly for
	// its complete snapshot, but never queue a write against stale input.
	deadline := time.Now().Add(2 * time.Second)
	for {
		e = syscall.Flock(int(lock.Fd()), kind|syscall.LOCK_NB)
		if e == nil {
			break
		}
		if kind != syscall.LOCK_SH || !errors.Is(e, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			return nil, fmt.Errorf("REVISION_CONFLICT，网关操作进行中: %w", e)
		}
		time.Sleep(25 * time.Millisecond)
	}
	if f, n := utils.ActiveNodeInfo(); f != form || n != id {
		return nil, errors.New("REVISION_CONFLICT，节点已切换")
	}
	c := sgContext{dir: dir, scope: form + "/" + id, now: time.Now().Unix(), auth: map[string]bool{}}
	data, e := os.ReadFile(filepath.Join(dir, "gateway-intent-v1.json"))
	if os.IsNotExist(e) {
		c.state = sgJournal{Version: 1, Active: domain.DefaultGatewayIntent()}
	} else if e != nil || json.Unmarshal(data, &c.state) != nil || c.state.Version != 1 {
		return nil, errors.New("网关配置损坏，已停止覆盖")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if c.lans, e = GatewayLANs(ctx); e != nil {
		return nil, e
	}
	if len(c.lans) > 0 {
		if c.devices, e = DiscoverGatewayDevices(ctx, c.scope, c.lans); e != nil {
			return nil, e
		}
	}
	// A bridge or a client can become available after daemon startup.
	// Retry unresolved explicit assignments during regular reconciliation
	// without extending a trial or treating a lease alone as proof.
	if op == "startup" || op == "restore" || op == "reconcile" && c.state.Trial == nil {
		if err := c.resolveAssignedNeighbors(ctx); err != nil {
			return nil, err
		}
	}
	c.loadBaseline()
	c.exits = gatewayAuthorizedExits()
	for _, x := range c.exits {
		if x.Enabled {
			c.auth[x.NodeID] = true
		}
	}
	out, e := c.handle(op, r)
	if op == "startup" || op == "reconcile" || op == "restore" {
		if e != nil {
			_ = os.WriteFile(c.warningPath(), []byte(e.Error()), 0600)
		} else {
			_ = os.Remove(c.warningPath())
		}
	}
	return out, e
}

func gatewayAuthorizedExits() []domain.ProxyExit {
	if st, e := sgReadProxy(); e != nil {
		return nil
	} else if st.Local != nil {
		exits := domain.RuntimeExits(st.Local.Policy.Exits, false)
		if base, _, e := activePluginBase(); e == nil {
			if cfg, e := loadPluginAt(base, domain.PluginNameProxy); e == nil {
				if pp, e := domain.DecodePluginProxy(cfg); e == nil && pp.MaxExits > 0 && len(exits) > pp.MaxExits {
					exits = exits[:pp.MaxExits]
				}
			}
		}
		return exits
	} else if st.Cloud != nil && !st.HasCloudExitRecord() {
		return domain.RuntimeExits(st.Cloud.Policy.Exits, false)
	}
	if base, _, err := activePluginBase(); err == nil {
		if cfg, err := loadPluginAt(base, domain.PluginNameProxy); err == nil {
			if pp, err := domain.DecodePluginProxy(cfg); err == nil {
				return domain.RuntimeExits(pp.EffectiveExits(), false)
			}
		}
	}
	return nil
}

// syncSmartGatewayOnTunnelUp restores persisted smart gateway rules and gateway.pins
// after service start/reload or GNB restart when running in Linux/OpenWrt gw mode.
func syncSmartGatewayOnTunnelUp() error {
	mode, err := runtimeModeForOS("linux")
	if err != nil || mode != "gw" {
		return nil
	}
	form, id := utils.ActiveNodeInfo()
	if id == "" {
		return nil
	}
	dir, err := utils.NodeRuntimePath(form, id)
	if err != nil {
		return err
	}
	var journal sgJournal
	if data, err := os.ReadFile(filepath.Join(dir, "gateway-intent-v1.json")); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	} else if json.Unmarshal(data, &journal) == nil && journal.Version == 1 && journal.Revision == 0 && journal.Trial == nil && journal.Projection == nil {
		return nil
	}
	_, err = runSmartGateway("restore", sgRequest{})
	return err
}
func cmdSmartGateway(args []string) int {
	if len(args) != 1 {
		return 2
	}
	var r sgRequest
	if args[0] != "startup" && args[0] != "reconcile" {
		dec := json.NewDecoder(io.LimitReader(os.Stdin, 262145))
		dec.DisallowUnknownFields()
		if dec.Decode(&r) != nil || dec.Decode(new(any)) != io.EOF {
			return printJSON(map[string]string{"failure": "请求格式错误", "code": "INVALID"})
		}
	}
	v, e := runSmartGateway(args[0], r)
	if e != nil {
		return printJSON(map[string]string{"failure": e.Error()})
	}
	if v == nil {
		v = map[string]bool{"success": true}
	}
	return printJSON(v)
}

func sgRead(op string) bool {
	switch op {
	case "plan", "state", "devices", "explain", "dns/check":
		return true
	}
	return false
}
