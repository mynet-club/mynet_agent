package nodes

import (
	"encoding/json"
	"strings"

	"github.com/mynet-club/mynet_agent/shared/creds"
	"github.com/mynet-club/mynet_agent/shared/tunnelstate"
)

// Operations runs under the caller's configuration writer lock.
type Operations struct {
	Query   Query
	Execute func([]string) (any, error)
	Want    func(bool, string)
}
type Outcome struct {
	Applied, Started       any
	Stage, Message, Driver string
	Steps                  []map[string]any
	Data                   map[string]any
	Invalid                bool
	Recovered              bool
	RecoveryError          string
}

func (o *Outcome) step(id, name string, err error) {
	state := "done"
	if err != nil {
		state = "failed"
		o.Stage = id
		o.Message = name + "失败: " + err.Error()
	}
	o.Steps = append(o.Steps, map[string]any{"id": id, "name": name, "state": state})
}

func (a Operations) Prepare() (out Outcome) {
	for _, step := range []struct {
		id, name string
		args     []string
	}{
		{"keys", "准备本机身份", []string{"config", "keys", "ensure", "--json"}},
		{"sync", "同步公钥与启用设备", []string{"config", "keys", "sync", "--connect", "--json"}},
		{"pull", "加载网络配置", []string{"config", "pull", "--download-only", "--json"}},
	} {
		_, err := a.Query(step.args)
		out.step(step.id, step.name, err)
		if err != nil {
			return
		}
	}
	return
}

func driver(m map[string]any) string {
	active, _ := m["active"].(map[string]any)
	for _, src := range []map[string]any{active, m} {
		if d, _ := src["driver"].(string); d == "gnb" || d == "wireguard" {
			return d
		}
	}
	return ""
}

func (a Operations) ActiveDriver() string {
	m, err := a.Query([]string{"config", "status", "--json"})
	if err != nil || m["initialized"] != true {
		return ""
	}
	return driver(m)
}

type switchSnapshot struct {
	initialized     bool
	mode            string
	tenant          string
	node            string
	driver          string
	account         string
	credTenant      string
	hasCred         bool
	wanted, running bool
}

func (a Operations) captureSwitchSnapshot() switchSnapshot {
	snap := switchSnapshot{}
	if c := creds.LoadCredential(); c != nil && strings.TrimSpace(c.Token) != "" {
		snap.hasCred = true
		snap.account = strings.TrimSpace(c.UserID)
		snap.credTenant = strings.TrimSpace(c.TenantID)
	}
	m, err := a.Query([]string{"config", "status", "--json"})
	if err != nil || m["initialized"] != true {
		return snap
	}
	snap.initialized = true
	snap.driver = driver(m)
	intent := tunnelstate.Load()
	snap.wanted = intent.WantRunning && intent.Driver == snap.driver
	if want, ok := m["want_running"].(bool); ok {
		snap.wanted = want
	}
	if running, ok := m["running"].(bool); ok {
		snap.running = running
	} else if snap.wanted && snap.driver != "" {
		_, err := a.Execute([]string{"service", "status", snap.driver})
		snap.running = err == nil
	}
	snap.mode, _ = m["mode"].(string)
	if active, ok := m["active"].(map[string]any); ok {
		snap.tenant = anyString(active["tenant_id"])
		snap.node = anyString(active["node_id"])
	}
	return snap
}

func (s switchSnapshot) rollbackUseArgs() []string {
	switch s.mode {
	case "local":
		return []string{"config", "use", "local", "--json"}
	case "online":
		if s.tenant == "" {
			return nil
		}
		argv := []string{"config", "use", "online", "--json", "--tenant", s.tenant}
		if s.node != "" {
			argv = append(argv, "--node", s.node)
		}
		return argv
	default:
		return nil
	}
}

// rollbackAllowed checks that account/tenant authorization did not change during switch.
// Cross-account or cross-tenant rollback is strictly forbidden.
func rollbackAllowed(snap switchSnapshot) (bool, string) {
	if !snap.initialized || snap.driver == "" {
		return false, ""
	}
	cur := creds.LoadCredential()
	curHasCred := cur != nil && strings.TrimSpace(cur.Token) != ""
	if snap.hasCred {
		if !curHasCred {
			return false, "原账号会话已退出，已禁止恢复旧身份连接"
		}
		if strings.TrimSpace(cur.UserID) != snap.account || strings.TrimSpace(cur.TenantID) != snap.credTenant {
			return false, "账号或租户已切换，已禁止跨账号/跨租户恢复旧连接"
		}
	} else if curHasCred {
		return false, "当前登录租户与原节点租户不一致，已禁止跨租户恢复旧连接"
	}
	if snap.mode == "online" && snap.tenant != "" && curHasCred && strings.TrimSpace(cur.TenantID) != "" && strings.TrimSpace(cur.TenantID) != snap.tenant {
		return false, "当前登录租户与原节点租户不一致，已禁止跨租户恢复旧连接"
	}
	return true, ""
}

func (a Operations) rollbackSwitch(out *Outcome, snap switchSnapshot, switchedConfig bool) {
	ok, reason := rollbackAllowed(snap)
	if !ok {
		if reason != "" {
			out.RecoveryError = reason
			out.Steps = append(out.Steps, map[string]any{"id": "rollback", "name": "恢复原连接", "state": "skipped"})
			if a.Want != nil && snap.driver != "" {
				a.Want(false, snap.driver)
			}
		}
		return
	}
	if switchedConfig {
		useArgs := snap.rollbackUseArgs()
		if len(useArgs) == 0 {
			out.RecoveryError = "缺少原配置上下文，无法恢复原连接"
			out.Steps = append(out.Steps, map[string]any{"id": "rollback", "name": "恢复原连接", "state": "failed"})
			if a.Want != nil {
				a.Want(false, snap.driver)
			}
			return
		}
		if _, err := a.Query(useArgs); err != nil {
			out.RecoveryError = "恢复原激活配置失败: " + err.Error()
			out.Steps = append(out.Steps, map[string]any{"id": "rollback", "name": "恢复原连接", "state": "failed"})
			if a.Want != nil {
				a.Want(false, snap.driver)
			}
			return
		}
		if _, err := a.Execute([]string{"apply", "--active"}); err != nil {
			out.RecoveryError = "恢复原运行配置失败: " + err.Error()
			out.Steps = append(out.Steps, map[string]any{"id": "rollback", "name": "恢复原连接", "state": "failed"})
			if a.Want != nil {
				a.Want(false, snap.driver)
			}
			return
		}
	}
	if ok, reason := rollbackAllowed(snap); !ok {
		out.RecoveryError = reason
		return
	}
	if !snap.wanted || !snap.running {
		if a.Want != nil {
			a.Want(snap.wanted, snap.driver)
		}
		return
	}
	if _, err := a.Execute([]string{"service", "start", snap.driver}); err != nil {
		out.RecoveryError = "恢复原驱动启动失败: " + err.Error()
		out.Steps = append(out.Steps, map[string]any{"id": "rollback", "name": "恢复原连接", "state": "failed"})
		if a.Want != nil {
			a.Want(false, snap.driver)
		}
		return
	}
	if _, err := a.Execute([]string{"apply", "--auto"}); err != nil {
		out.RecoveryError = "恢复原连接路由失败: " + err.Error()
		if _, stopErr := a.Execute([]string{"service", "stop", snap.driver}); stopErr != nil {
			out.RecoveryError += "，停止失败: " + stopErr.Error()
		}
		if a.Want != nil {
			a.Want(false, snap.driver)
		}
		out.Steps = append(out.Steps, map[string]any{"id": "rollback", "name": "恢复原连接", "state": "failed"})
		return
	}
	if a.Want != nil {
		a.Want(true, snap.driver)
	}
	out.Recovered = true
	out.Steps = append(out.Steps, map[string]any{"id": "rollback", "name": "恢复原连接", "state": "done"})
}

func (a Operations) Connect(tenant, node string) (out Outcome) {
	out.Steps = []map[string]any{}
	m, err := a.Query([]string{"config", "status", "--json"})
	if err != nil {
		out.Stage = "identity"
		out.Message = "读取设备身份失败: " + err.Error()
		return
	}
	active, _ := m["active"].(map[string]any)
	id, _ := active["node_id"].(string)
	d := driver(m)
	if m["initialized"] != true || m["mode"] != "online" || id == "" || d == "" || node != "" && (id != node || active["tenant_id"] != tenant) {
		out.Stage = "identity"
		out.Invalid = true
		out.Message = "请先登录并选择云端设备，再接入本机"
		return
	}
	out = a.Prepare()
	if out.Stage != "" {
		return
	}
	return a.start(out, d, freshConnect)
}

func (a Operations) Switch(args []string) (out Outcome) {
	snap := a.captureSwitchSnapshot()
	if snap.driver != "" {
		if _, err := a.Execute([]string{"service", "stop", snap.driver}); err != nil && snap.running {
			return Outcome{Stage: "stop", Message: "停止原连接失败: " + err.Error()}
		}
	}
	data, err := a.Query(args)
	if err != nil {
		out.Stage = "switch"
		out.Message = err.Error()
		out.Invalid = true
		if snap.driver != "" {
			a.rollbackSwitch(&out, snap, false)
		}
		return
	}
	out.Data = data
	out = a.start(out, driver(data), keepRunning)
	if out.Stage != "started" && out.Stage != "routes" && snap.driver != "" {
		a.rollbackSwitch(&out, snap, true)
	}
	return out
}

type startPolicy int

const (
	freshConnect startPolicy = iota
	keepRunning
	projectOnly
)

func (a Operations) Apply(start bool) Outcome {
	policy := projectOnly
	if start {
		policy = keepRunning
	}
	return a.start(Outcome{}, "", policy)
}

// A switch keeps the selected driver running on a route warning. A fresh
// connect must stop a partial start before returning a failure.
func (a Operations) start(out Outcome, d string, policy startPolicy) Outcome {
	applied, err := a.Execute([]string{"apply", "--active"})
	out.Applied = applied
	out.step("apply", "生成运行配置", err)
	if err != nil {
		if m, ok := applied.(map[string]any); ok {
			if detail, _ := m["stderr"].(string); strings.TrimSpace(detail) != "" {
				out.Message = strings.TrimSpace(detail)
			}
		}
	} else if policy == projectOnly {
		out.Stage = "applied"
		return out
	}
	if err != nil {
		return out
	}
	if d == "" {
		d = a.ActiveDriver()
		if d == "" {
			d = "gnb"
		}
	}
	out.Driver = d
	for _, step := range []struct {
		id, name string
		args     []string
	}{
		{"start", "启动网络连接", []string{"service", "start", d}},
		{"routes", "应用系统路由", []string{"apply", "--auto"}},
	} {
		v, err := a.Execute(step.args)
		out.step(step.id, step.name, err)
		if err != nil {
			if policy == freshConnect {
				_, stopErr := a.Execute([]string{"service", "stop", d})
				state := "done"
				if stopErr != nil {
					state = "failed"
				}
				out.Steps = append(out.Steps, map[string]any{"id": "cleanup", "name": "停止未完成的连接", "state": state})
				a.Want(false, d)
				if m, ok := v.(map[string]any); ok {
					if detail, _ := m["stderr"].(string); strings.TrimSpace(detail) != "" {
						out.Message = step.name + "失败: " + strings.TrimSpace(detail)
					}
				}
			}
			return out
		}
		if step.id == "start" {
			out.Started = v
		}
		if policy == keepRunning && step.id == "start" {
			a.Want(true, d)
		}
	}
	if policy == freshConnect {
		a.Want(true, d)
	}
	out.Stage = "started"
	out.Message = "连接已启动，正在检查实际状态"
	return out
}

// Deploy accepts the exact cloud reply to avoid rounding numeric node IDs.
// A failed local step never replays the cloud binding.
func (a Operations) Deploy(raw []byte, tenant, node string, setup func([]string) (map[string]any, error)) Outcome {
	return a.DeployWithOptions(raw, tenant, node, setup, nil)
}

// DeployWithOptions runs setup, optional private-key import, and Connect under
// one atomic operation so callers do not stitch multiple write requests.
func (a Operations) DeployWithOptions(raw []byte, tenant, node string, setup func([]string) (map[string]any, error), importKey func() error) Outcome {
	var reply struct {
		Success bool
		Data    struct {
			Node struct {
				ID json.RawMessage `json:"node_id"`
			}
		}
	}
	if tenant == "" || node == "" || json.Unmarshal(raw, &reply) != nil || !reply.Success || strings.Trim(string(reply.Data.Node.ID), `"`) != node {
		return Outcome{Stage: "bind", Message: "云端未确认所选配置，已停止部署，请重新检测"}
	}
	return a.setupAndConnect(tenant, node, "", setup, importKey)
}

// SetupAndConnect atomically initializes an online node selection and brings up
// the connection. When switching away from another active node, failure triggers
// rollbackSwitch under the same cross-account/cross-tenant guards as Switch.
func (a Operations) SetupAndConnect(tenant, node, vpnType string, setup func([]string) (map[string]any, error)) Outcome {
	return a.setupAndConnect(tenant, node, vpnType, setup, nil)
}

func (a Operations) setupAndConnect(tenant, node, vpnType string, setup func([]string) (map[string]any, error), importKey func() error) Outcome {
	snap := a.captureSwitchSnapshot()
	changingNode := snap.initialized && snap.driver != "" && (snap.mode != "online" || snap.tenant != tenant || snap.node != node)
	if changingNode {
		if _, err := a.Execute([]string{"service", "stop", snap.driver}); err != nil && snap.running {
			return Outcome{Stage: "stop", Message: "停止原连接失败: " + err.Error()}
		}
	}
	argv := []string{"setup", "--online", "--tenant", tenant, "--node-id", node}
	if vpnType != "" {
		argv = append(argv, "--vpn-type", vpnType)
	}
	var out Outcome
	_, err := setup(argv)
	out.step("setup", "激活设备配置", err)
	if err == nil && importKey != nil {
		err = importKey()
		out.step("import_key", "导入本机私钥", err)
	}
	if err != nil {
		out.Invalid = true
		if out.Stage == "import_key" {
			out.Message = "导入本机私钥失败，请核对备份密钥"
		}
	} else {
		prefix := out.Steps
		out = a.Connect(tenant, node)
		out.Steps = append(prefix, out.Steps...)
	}
	if out.Stage != "started" && changingNode {
		a.rollbackSwitch(&out, snap, out.Stage != "setup")
	}
	return out
}
