package nodes

import (
	"encoding/json"
	"strings"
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
	if old := a.ActiveDriver(); old != "" {
		_, _ = a.Execute([]string{"service", "stop", old})
	}
	data, err := a.Query(args)
	if err != nil {
		out.Stage = "switch"
		out.Message = err.Error()
		out.Invalid = true
		return
	}
	out.Data = data
	return a.start(out, driver(data), keepRunning)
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
	if _, err := setup([]string{"setup", "--online", "--tenant", tenant, "--node-id", node}); err != nil {
		return Outcome{Stage: "setup", Message: "选节点失败: " + err.Error(), Invalid: true}
	}
	return a.Connect(tenant, node)
}
