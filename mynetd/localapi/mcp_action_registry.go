package localapi

import (
	"fmt"
	"strings"
)

const (
	mcpActionSchemaVersion   = "1.0.0"
	mcpActionRegistryVersion = "1.0.0"
)

type ActionAccess string

const (
	ActionAccessRead   ActionAccess = "read"
	ActionAccessWrite  ActionAccess = "write"
	ActionAccessHybrid ActionAccess = "hybrid"
)

type ActionRiskLevel string

const (
	ActionRiskL1 ActionRiskLevel = "L1"
	ActionRiskL2 ActionRiskLevel = "L2"
	ActionRiskL3 ActionRiskLevel = "L3"
)

type ActionScope string

const (
	ActionScopeLocal   ActionScope = "local"
	ActionScopeRemote  ActionScope = "remote"
	ActionScopeCloud   ActionScope = "cloud"
	ActionScopeNetwork ActionScope = "network"
	ActionScopeHelp    ActionScope = "help"
)

type ActionConfirmationPolicy string

const (
	ActionConfirmNone           ActionConfirmationPolicy = "none"
	ActionConfirmInline         ActionConfirmationPolicy = "inline"
	ActionConfirmExpandedImpact ActionConfirmationPolicy = "expanded_impact"
	ActionConfirmExplicitDanger ActionConfirmationPolicy = "explicit_danger"
)

// ActionDefinition 是 mynet_agent 侧统一动作注册表投影（对齐 mynet_ctl action-definition-v1.schema.json）。
type ActionDefinition struct {
	SchemaVersion      string                   `json:"schema_version"`
	ActionID           string                   `json:"action_id"`
	ActionVersion      string                   `json:"action_version"`
	TitleZH            string                   `json:"title_zh"`
	DescriptionZH      string                   `json:"description_zh"`
	Scope              ActionScope              `json:"scope"`
	Access             ActionAccess             `json:"access"`
	RiskLevel          ActionRiskLevel          `json:"risk_level"`
	TargetBinding      string                   `json:"target_binding"`
	RequiredCapability string                   `json:"required_capability"`
	RequiredPermission string                   `json:"required_permission"`
	ConfirmationPolicy ActionConfirmationPolicy `json:"confirmation_policy"`
	ConditionOrder     []string                 `json:"condition_order"`
	MCPToolName        string                   `json:"mcp_tool,omitempty"`
	ReadActionID       string                   `json:"read_action_id,omitempty"`
	WriteActionID      string                   `json:"write_action_id,omitempty"`
	SensitiveOutputs   []string                 `json:"sensitive_output_fields,omitempty"`
}

type ActionResolution struct {
	ActionID   string
	ToolName   string
	Access     ActionAccess
	RiskLevel  ActionRiskLevel
	IsMutating bool
	Args       map[string]any
	Definition ActionDefinition
}

type actionResolveError struct {
	Code    string
	Message string
}

func (e *actionResolveError) Error() string {
	return e.Message
}

func newActionDef(
	actionID, titleZH, descZH string,
	scope ActionScope,
	access ActionAccess,
	risk ActionRiskLevel,
	targetBinding, capability, permission string,
	confirm ActionConfirmationPolicy,
	conditionOrder []string,
	mcpTool string,
) ActionDefinition {
	if conditionOrder == nil {
		conditionOrder = []string{}
	}
	return ActionDefinition{
		SchemaVersion:      mcpActionSchemaVersion,
		ActionID:           actionID,
		ActionVersion:      mcpActionRegistryVersion,
		TitleZH:            titleZH,
		DescriptionZH:      descZH,
		Scope:              scope,
		Access:             access,
		RiskLevel:          risk,
		TargetBinding:      targetBinding,
		RequiredCapability: capability,
		RequiredPermission: permission,
		ConfirmationPolicy: confirm,
		ConditionOrder:     conditionOrder,
		MCPToolName:        mcpTool,
	}
}

// mcpActionRegistry 是 mynet_agent 侧统一动作注册表投影，覆盖全部 48 个 MCP 工具（含混合工具读写分支）、
// 7 个本机修复动作与 25 个云端提案动作，与 mynet_ctl/docs/knowledge-base/spec/schemas/action-registry.json 保持同源。
var mcpActionRegistry = buildMCPActionRegistry()

func buildMCPActionRegistry() []ActionDefinition {
	defs := []ActionDefinition{
		// ── Local MCP tools ──
		newActionDef("local.status.get", "查看本机状态", "读取本机 mynetd 状态、网关连接态、节点运行态与 UTC 加速状态（只读）。", ActionScopeLocal, ActionAccessRead, ActionRiskL1, "local_device", "local.read", "mynet.local.read", ActionConfirmNone, nil, "get_local_status"),
		newActionDef("local.accel.status", "查看域名加速状态", "读取本机 PC 加速开关、DNS hook 运行态与出口探测状态（只读）。", ActionScopeLocal, ActionAccessRead, ActionRiskL1, "local_device", "local.read", "mynet.local.read", ActionConfirmNone, nil, "get_local_acceleration_status"),
		newActionDef("local.accel.toggle", "开关本机域名加速", "开启或关闭本机 PC 加速与 DNS 分流（自动保存并 apply，关闭时恢复系统 DNS 与路由）。", ActionScopeLocal, ActionAccessWrite, ActionRiskL2, "local_device", "local.write", "mynet.local.write", ActionConfirmInline, []string{"enabled", "dns_enabled"}, "set_local_acceleration"),
		newActionDef("local.accel.domains.list", "查看自定义分流域名", "读取本机自定义加速域名、云端基线与拦截列表（只读分支）。", ActionScopeLocal, ActionAccessRead, ActionRiskL1, "local_device", "local.read", "mynet.local.read", ActionConfirmNone, nil, "mynet_manage_exit_domains"),
		newActionDef("local.accel.domains.manage", "管理自定义分流域名", "添加或移除本机单出口自定义加速域名（写分支，保留无关配置）。", ActionScopeLocal, ActionAccessWrite, ActionRiskL2, "local_device", "local.write", "mynet.local.write", ActionConfirmInline, []string{"domain"}, "mynet_manage_exit_domains"),
		newActionDef("local.accel.domains.batch", "批量管理自定义分流域名", "批量预检并增删本机自定义加速域名，区分新增、重复、云端覆盖、拦截冲突与无效项，保留无关配置。", ActionScopeLocal, ActionAccessWrite, ActionRiskL2, "local_device", "local.write", "mynet.local.write", ActionConfirmExpandedImpact, []string{"add_domains", "remove_domains"}, ""),
		func() ActionDefinition {
			d := newActionDef("local.utc_relay.status", "查看个人加密中转状态", "读取本机个人 UTC 加密中转（utc-edge）运行状态与端口（只读，不含敏感指纹）。", ActionScopeLocal, ActionAccessRead, ActionRiskL1, "local_device", "local.read", "mynet.local.read", ActionConfirmNone, nil, "get_local_utc_relay_status")
			d.SensitiveOutputs = []string{"spki_sha256"}
			return d
		}(),
		newActionDef("local.utc_relay.toggle", "启停个人加密中转", "启动或暂停本机个人 UTC 加密中转进程（utc-edge）。", ActionScopeLocal, ActionAccessWrite, ActionRiskL2, "local_device", "local.write", "mynet.local.write", ActionConfirmInline, []string{"enabled"}, "set_local_utc_relay"),
		newActionDef("local.remote_monitor.get", "查看远程指令策略", "读取本机远程监控与云端指令接收（accept_remote_commands）策略开关（只读）。", ActionScopeLocal, ActionAccessRead, ActionRiskL1, "local_device", "local.read", "mynet.local.read", ActionConfirmNone, nil, "get_local_remote_monitor_policy"),
		newActionDef("local.remote_monitor.set", "变更远程指令接收策略", "修改本机远程监控与云端指令接收安全策略（高危安全边界变更，需显式确认）。", ActionScopeLocal, ActionAccessWrite, ActionRiskL3, "local_device", "local.write", "mynet.local.write", ActionConfirmExplicitDanger, []string{"enabled", "reason"}, ""),
		newActionDef("local.logs.get", "查看本机运行日志", "读取本机最近运行事件与 mynetd/gnb 日志尾部（只读，最多 100 行）。", ActionScopeLocal, ActionAccessRead, ActionRiskL1, "local_device", "local.read", "mynet.local.read", ActionConfirmNone, nil, "get_local_logs"),
		newActionDef("local.check.run", "运行本机健康检查", "执行只读健康检查 mynet check，核对系统能力、网关、密钥权限与驱动一致性。", ActionScopeLocal, ActionAccessRead, ActionRiskL1, "local_device", "local.read", "mynet.local.read", ActionConfirmNone, nil, "run_local_check"),
		newActionDef("local.parity.run", "检查对端配置一致性", "执行只读对端一致性检查 mynet config parity --json，对比 zip/crypto/passcode。", ActionScopeLocal, ActionAccessRead, ActionRiskL1, "local_device", "local.read", "mynet.local.read", ActionConfirmNone, nil, "run_local_parity"),
		newActionDef("local.repair.run", "执行本机网络修复", "执行本机白名单内的网络修复动作（apply-config / refresh-routes / restart-gnb / restart-wireguard）。", ActionScopeLocal, ActionAccessWrite, ActionRiskL2, "local_device", "local.write", "mynet.local.write", ActionConfirmInline, []string{"action_id"}, "run_local_repair"),
		newActionDef("local.repair.check", "运行健康检查", "检查配置、驱动与系统路由是否一致（mynet check）。", ActionScopeLocal, ActionAccessRead, ActionRiskL1, "local_device", "local.read", "mynet.local.read", ActionConfirmNone, nil, "run_local_check"),
		newActionDef("local.repair.parity", "检查对端一致性", "对比 node.conf 与对端约定（zip / crypto / passcode）。", ActionScopeLocal, ActionAccessRead, ActionRiskL1, "local_device", "local.read", "mynet.local.read", ActionConfirmNone, nil, "run_local_parity"),
		newActionDef("local.repair.status", "刷新节点状态", "重新读取本机节点运行态（mynet status --json）。", ActionScopeLocal, ActionAccessRead, ActionRiskL1, "local_device", "local.read", "mynet.local.read", ActionConfirmNone, nil, "get_local_status"),
		newActionDef("local.repair.apply_config", "应用当前配置", "把当前节点配置渲染为驱动原生配置（mynet apply）。", ActionScopeLocal, ActionAccessWrite, ActionRiskL2, "local_device", "local.write", "mynet.local.write", ActionConfirmInline, nil, "run_local_repair"),
		newActionDef("local.repair.refresh_routes", "刷新路由", "重新下发路由（mynet refresh-routes）。", ActionScopeLocal, ActionAccessWrite, ActionRiskL2, "local_device", "local.write", "mynet.local.write", ActionConfirmInline, nil, "run_local_repair"),
		newActionDef("local.repair.restart_gnb", "重启 gnb 隧道", "重启 gnb 驱动进程（mynet service restart gnb）。", ActionScopeLocal, ActionAccessWrite, ActionRiskL2, "local_device", "local.write", "mynet.local.write", ActionConfirmInline, nil, "run_local_repair"),
		newActionDef("local.repair.restart_wireguard", "重启 wireguard 隧道", "重启 wireguard 驱动（mynet service restart wireguard）。", ActionScopeLocal, ActionAccessWrite, ActionRiskL2, "local_device", "local.write", "mynet.local.write", ActionConfirmInline, nil, "run_local_repair"),
		newActionDef("local.devices.list", "查看组网设备列表", "读取本机当前节点状态与已缓存的关联对端设备名称列表（只读）。", ActionScopeLocal, ActionAccessRead, ActionRiskL1, "local_device", "local.read", "mynet.local.read", ActionConfirmNone, nil, "mynet_list_devices"),
		newActionDef("local.share.list", "浏览共享目录文件", "列出本机已授权共享目录内的文件与子目录（只读，严格禁止越权访问目录外路径）。", ActionScopeLocal, ActionAccessRead, ActionRiskL1, "local_device", "local.read", "mynet.local.read", ActionConfirmNone, nil, "mynet_list_share_files"),
		newActionDef("local.share.read", "读取共享目录文件", "读取本机已授权共享目录内的文本文件内容（上限 64KB，严禁路径遍历）。", ActionScopeLocal, ActionAccessRead, ActionRiskL1, "local_device", "local.read", "mynet.local.read", ActionConfirmNone, nil, "mynet_read_share_file"),
		newActionDef("local.share.write", "写入共享目录文件", "向本机已开启的授权共享目录写入文本文件（严禁路径遍历；共享未启用时拒绝写入）。", ActionScopeLocal, ActionAccessWrite, ActionRiskL2, "local_device", "local.write", "mynet.local.write", ActionConfirmInline, []string{"path"}, "mynet_write_share_file"),
		newActionDef("local.upgrade.status", "查看版本与更新状态", "读取本机当前版本、更新渠道、可用新版本、上次检查结果与回滚观察状态（只读）。", ActionScopeLocal, ActionAccessRead, ActionRiskL1, "local_device", "local.read", "mynet.local.read", ActionConfirmNone, nil, "get_upgrade_status"),
		newActionDef("local.upgrade.check", "检查可用更新", "立即向 ctl.mynet.club 检查本机组件是否有可用更新或缺失（只读探测，不替换二进制）。", ActionScopeLocal, ActionAccessRead, ActionRiskL1, "local_device", "local.read", "mynet.local.read", ActionConfirmNone, nil, "check_upgrade"),
		newActionDef("local.upgrade.set_config", "修改自动更新策略", "修改本机自动升级策略（enabled / channel / mode / check_interval_hours / maintenance_window / pinned_version）。", ActionScopeLocal, ActionAccessWrite, ActionRiskL2, "local_device", "local.write", "mynet.local.write", ActionConfirmInline, []string{"channel", "mode"}, "set_upgrade_config"),
		newActionDef("local.upgrade.run", "执行版本升级", "仅升级或补齐本机组件，不能用于远端升级。禁止以部署或重新认领代替升级。", ActionScopeLocal, ActionAccessWrite, ActionRiskL3, "local_device", "local.write", "mynet.local.write", ActionConfirmExplicitDanger, []string{"component", "channel"}, "run_upgrade"),
		newActionDef("local.node.claim", "认领并绑定节点", "将指定 node_id（或 64 位 hex 引导 token）认领到本机并渲染驱动配置，随后自动执行 mynet check 自检。", ActionScopeLocal, ActionAccessWrite, ActionRiskL3, "local_device", "local.write", "mynet.local.write", ActionConfirmExplicitDanger, []string{"node_id", "vpn_type", "endpoint"}, "node_claim"),
		newActionDef("local.config.use", "切换节点配置上下文", "切换本机活动节点身份（mynet config use online --tenant T [--node ID] 或 local），不删除旧身份文件。", ActionScopeLocal, ActionAccessWrite, ActionRiskL2, "local_device", "local.write", "mynet.local.write", ActionConfirmExpandedImpact, []string{"mode", "tenant_id", "node_id"}, "config_use"),
		newActionDef("local.gateway_proxy.get", "查看旁路网关分流策略", "读取本机旁路网关代理分流策略（role / region / policy / exits / dirty 状态，只读）。", ActionScopeLocal, ActionAccessRead, ActionRiskL1, "local_device", "local.read", "mynet.local.read", ActionConfirmNone, nil, "get_gateway_proxy"),
		newActionDef("local.gateway_proxy.set", "配置旁路网关分流策略", "配置并应用本机旁路网关代理分流策略（双控写意图 → 自动回写云端 → 自动执行 mynet proxy apply）。", ActionScopeLocal, ActionAccessWrite, ActionRiskL3, "local_device", "local.write", "mynet.local.write", ActionConfirmExplicitDanger, []string{"enabled", "role", "region", "policy", "exit_node_ids"}, "set_gateway_proxy"),

		// ── Remote MCP tools ──
		newActionDef("remote.install.plan", "查询远端安装方案", "为远端 Linux 或 OpenWrt 节点生成安装、升级或维护方案（只读，不连接 SSH）。", ActionScopeRemote, ActionAccessRead, ActionRiskL1, "none", "remote.read", "mynet.remote.read", ActionConfirmNone, []string{"target_os", "arch"}, "get_remote_install_plan"),
		newActionDef("remote.health.check", "检查远程节点健康", "只读检查远程 MyNet 节点健康状态（API 直连或 SSH/OrbStack 免密诊断）。", ActionScopeRemote, ActionAccessRead, ActionRiskL1, "node_id", "remote.read", "mynet.remote.read", ActionConfirmNone, []string{"node_id", "target"}, "remote_check_health"),
		newActionDef("remote.deploy.node", "远程安装 Linux 节点", "通过本机 MCP 端到端在远端 Linux 主机或本机 OrbStack 虚拟机上完成安装、认领与可选旁路网关配置。", ActionScopeRemote, ActionAccessWrite, ActionRiskL3, "ssh_host_fingerprint", "remote.write", "mynet.remote.write", ActionConfirmExplicitDanger, []string{"transport", "target", "node_id", "node_name", "enable_gateway"}, "remote_deploy_node"),
		newActionDef("remote.gateway.set_dns", "远程设置网关与 DNS", "通过 SSH 为其他 Linux 或 Windows 主机设置指定 MyNet 节点作为默认网关与 DNS。", ActionScopeRemote, ActionAccessWrite, ActionRiskL3, "ssh_host_fingerprint", "remote.write", "mynet.remote.write", ActionConfirmExplicitDanger, []string{"transport", "target", "target_os", "gateway_ip", "dns_ip"}, "remote_set_gateway_dns"),
		newActionDef("remote.deploy.openwrt", "远程安装 OpenWrt 路由器", "为远端 OpenWrt 路由器执行远程安装、认领与上线验收。", ActionScopeRemote, ActionAccessWrite, ActionRiskL3, "ssh_host_fingerprint", "remote.write", "mynet.remote.write", ActionConfirmExplicitDanger, []string{"target", "pkg_mgr", "node_id", "node_name"}, "remote_deploy_openwrt"),
		newActionDef("remote.upgrade.run", "远端原位升级", "仅为指定 SSH 目标执行原位升级预览与受保护升级（支持 agent/gnb/utc/align，禁止重装和重新认领）。", ActionScopeRemote, ActionAccessWrite, ActionRiskL3, "ssh_host_fingerprint", "remote.write", "mynet.remote.write", ActionConfirmExplicitDanger, []string{"target", "component", "channel"}, "remote_upgrade"),

		// ── Network MCP tools ──
		newActionDef("network.health.audit", "批量巡检整网节点与延迟矩阵", "只读批量巡检整网或多个 MyNet 节点的健康状态并生成延迟/丢包矩阵。", ActionScopeNetwork, ActionAccessRead, ActionRiskL1, "none", "network.read", "mynet.network.read", ActionConfirmNone, nil, "network_health_audit"),
		newActionDef("network.tuning.diagnose", "排查网络与调优建议", "只读执行 MyNet 连通性排查五步法与 TCP/隧道调优体检，联动知识库返回根因线索与白名单建议。", ActionScopeNetwork, ActionAccessRead, ActionRiskL1, "ssh_host_fingerprint", "network.read", "mynet.network.read", ActionConfirmNone, []string{"scope", "target", "symptom"}, "diagnose_network_tuning"),
		newActionDef("network.tuning.apply", "执行网络调优与修复", "在本机或远端节点执行固定白名单内的网络调优与修复动作（零任意命令执行，支持备份与回滚）。", ActionScopeNetwork, ActionAccessWrite, ActionRiskL3, "ssh_host_fingerprint", "network.write", "mynet.network.write", ActionConfirmExplicitDanger, []string{"action", "scope", "target", "iface"}, "apply_network_tuning"),
		newActionDef("network.task.status", "查看巡检进度", "按任务号恢复后台巡检进度，含完成数、耗时和摘要（只读）。", ActionScopeNetwork, ActionAccessRead, ActionRiskL1, "none", "network.read", "mynet.network.read", ActionConfirmNone, nil, "get_task_status"),
		newActionDef("network.task.result", "查看巡检明细", "按分区和偏移量读取巡检明细（nodes、anomalies、local、matrix 或 kb，只读）。", ActionScopeNetwork, ActionAccessRead, ActionRiskL1, "none", "network.read", "mynet.network.read", ActionConfirmNone, nil, "get_task_result"),
		newActionDef("network.task.cancel", "取消巡检", "取消本次只读巡检任务，再查询状态确认。", ActionScopeNetwork, ActionAccessWrite, ActionRiskL2, "none", "network.write", "mynet.network.write", ActionConfirmInline, []string{"task_id"}, "cancel_task"),
		newActionDef("network.topology.get", "查看网络拓扑", "只读查看已管理设备与本机的连接、来源和观测时间。", ActionScopeNetwork, ActionAccessRead, ActionRiskL1, "none", "network.read", "mynet.network.read", ActionConfirmNone, nil, "get_network_topology"),
		newActionDef("network.connection.diagnose", "诊断设备连接", "指定 source_id（默认 local）和 destination_id，或按设备名选择，只读诊断设备间路径。", ActionScopeNetwork, ActionAccessRead, ActionRiskL1, "node_id", "network.read", "mynet.network.read", ActionConfirmNone, []string{"source_id", "destination_id"}, "diagnose_connection"),
		newActionDef("network.history.get", "查看巡检历史", "读取本机脱敏巡检报告和通知，node_id 可查看同路径历史及基线（只读）。", ActionScopeNetwork, ActionAccessRead, ActionRiskL1, "none", "network.read", "mynet.network.read", ActionConfirmNone, nil, "get_network_history"),
		newActionDef("network.monitor.get", "查看定期巡检设置", "读取本机定期只读巡检策略与下次执行时间（只读分支）。", ActionScopeNetwork, ActionAccessRead, ActionRiskL1, "local_device", "network.read", "mynet.network.read", ActionConfirmNone, nil, "manage_network_monitor"),
		newActionDef("network.monitor.configure", "定期巡检设置", "修改本机定期只读巡检开关、间隔与静默时间（写分支，需明确确认）。", ActionScopeNetwork, ActionAccessWrite, ActionRiskL2, "local_device", "network.write", "mynet.network.write", ActionConfirmInline, []string{"enabled", "interval_minutes", "quiet_start", "quiet_end"}, "manage_network_monitor"),
		newActionDef("network.history.clear", "清理巡检历史", "仅在确认后删除本机脱敏巡检记录和通知（不可恢复）。", ActionScopeNetwork, ActionAccessWrite, ActionRiskL2, "local_device", "network.write", "mynet.network.write", ActionConfirmExplicitDanger, nil, "clear_network_history"),
		newActionDef("network.operation.verify", "核验变更结果", "只读复测原目标，核对版本、身份或调优效果。", ActionScopeNetwork, ActionAccessRead, ActionRiskL1, "none", "network.read", "mynet.network.read", ActionConfirmNone, nil, "verify_operation"),
		newActionDef("network.operation.rollback", "恢复变更", "核对当前状态与原快照后预览并恢复原变更（需再次确认）。", ActionScopeNetwork, ActionAccessWrite, ActionRiskL3, "none", "network.write", "mynet.network.write", ActionConfirmExplicitDanger, []string{"operation_id"}, "rollback_operation"),

		// ── Help / KB MCP tools ──
		newActionDef("help.kb.search_local", "查询排障知识", "在本机离线知识库和已保存的经验中搜索（只读）。", ActionScopeHelp, ActionAccessRead, ActionRiskL1, "none", "help.read", "mynet.help.read", ActionConfirmNone, nil, "search_knowledge_base"),
		newActionDef("help.kb.contribute", "沉淀排障经验到知识库", "将排查并验证解决成功的故障/调优经验自动脱敏并沉淀到本机知识库。", ActionScopeHelp, ActionAccessWrite, ActionRiskL2, "local_device", "local.write", "mynet.local.write", ActionConfirmInline, []string{"title", "symptom", "root_cause", "solution"}, "contribute_kb_case"),

		// ── Cloud MCP tools & cloud proposal actions ──
		newActionDef("cloud.auth.status", "检查云端登录状态", "读取本机当前登录账号态（邮箱、user_id、tenant_id、token 有效期与脱敏预览，只读）。", ActionScopeCloud, ActionAccessRead, ActionRiskL1, "none", "cloud.read", "mynet.cloud.read", ActionConfirmNone, nil, "auth_status"),
		newActionDef("cloud.node.list", "查看云端节点列表", "通过本机 mynetd 中继查询当前账号下的节点列表（只读）。", ActionScopeCloud, ActionAccessRead, ActionRiskL1, "tenant_resource", "cloud.read", "mynet.cloud.read", ActionConfirmNone, nil, "node_list"),
		newActionDef("cloud.node.create", "新建云端节点", "在后端创建新节点记录（POST /api/v1/nodes/quick-create）。", ActionScopeCloud, ActionAccessWrite, ActionRiskL2, "tenant_resource", "cloud.write", "mynet.cloud.write", ActionConfirmInline, []string{"node_name", "vpn_type", "description"}, "node_create"),
		func() ActionDefinition {
			d := newActionDef("cloud.node.issue_claim_token", "签发一次性认领凭证", "为指定节点签发一次性设备绑定凭证（claim_token 仅走受保护展示通道，禁止进入模型上下文）。", ActionScopeCloud, ActionAccessWrite, ActionRiskL3, "node_id", "cloud.write", "mynet.cloud.write", ActionConfirmExplicitDanger, []string{"node_id"}, "node_issue_claim_token")
			d.SensitiveOutputs = []string{"claim_token"}
			return d
		}(),
		newActionDef("cloud.node.rename", "重命名云端节点", "修改云端节点名称或备注信息。", ActionScopeCloud, ActionAccessWrite, ActionRiskL2, "node_id", "cloud.write", "mynet.cloud.write", ActionConfirmInline, []string{"node_id", "node_name"}, ""),
		newActionDef("cloud.node.update_status", "更新云端节点状态", "启用或停用云端节点状态。", ActionScopeCloud, ActionAccessWrite, ActionRiskL2, "node_id", "cloud.write", "mynet.cloud.write", ActionConfirmInline, []string{"node_id", "status"}, ""),
		newActionDef("cloud.node.update_auto_mesh", "更新节点自动互通策略", "切换云端节点的 auto_mesh 全网互通或按需触达模式。", ActionScopeCloud, ActionAccessWrite, ActionRiskL2, "node_id", "cloud.write", "mynet.cloud.write", ActionConfirmInline, []string{"node_id", "auto_mesh"}, ""),
		newActionDef("cloud.node.update_mesh_peers", "更新节点按需互通白名单", "更新云端节点的按需互通对端节点白名单。", ActionScopeCloud, ActionAccessWrite, ActionRiskL2, "node_id", "cloud.write", "mynet.cloud.write", ActionConfirmInline, []string{"node_id", "peer_node_ids"}, ""),
		newActionDef("cloud.node.create_claim_token", "签发一次性认领凭证", "为指定云端节点签发一次性认领命令（claim_token 仅走受保护展示通道）。", ActionScopeCloud, ActionAccessWrite, ActionRiskL3, "node_id", "cloud.write", "mynet.cloud.write", ActionConfirmExplicitDanger, []string{"node_id"}, ""),
		newActionDef("cloud.node.publish_bundle", "重新发布节点配置包", "为指定云端节点重新生成并发布最新配置包（Bundle）。", ActionScopeCloud, ActionAccessWrite, ActionRiskL2, "node_id", "cloud.write", "mynet.cloud.write", ActionConfirmInline, []string{"node_id"}, ""),
		newActionDef("cloud.node.delete", "删除云端节点", "永久删除指定云端节点（不可恢复）。", ActionScopeCloud, ActionAccessWrite, ActionRiskL3, "node_id", "cloud.write", "mynet.cloud.write", ActionConfirmExplicitDanger, []string{"node_id"}, ""),
		newActionDef("cloud.route.send_request", "发送路由连接申请", "向好友节点发送路由连接申请。", ActionScopeCloud, ActionAccessWrite, ActionRiskL2, "tenant_resource", "cloud.write", "mynet.cloud.write", ActionConfirmInline, []string{"source_node_id", "target_node_id", "target_user_id"}, ""),
		newActionDef("cloud.route.approve_request", "批准路由连接请求", "批准收到的好友路由连接申请并下发拓扑配置。", ActionScopeCloud, ActionAccessWrite, ActionRiskL2, "tenant_resource", "cloud.write", "mynet.cloud.write", ActionConfirmInline, []string{"request_id"}, ""),
		newActionDef("cloud.route.reject_request", "拒绝路由连接请求", "拒绝收到的好友路由连接申请。", ActionScopeCloud, ActionAccessWrite, ActionRiskL2, "tenant_resource", "cloud.write", "mynet.cloud.write", ActionConfirmInline, []string{"request_id"}, ""),
		newActionDef("cloud.route.delete", "删除路由", "删除指定云端路由连接。", ActionScopeCloud, ActionAccessWrite, ActionRiskL3, "tenant_resource", "cloud.write", "mynet.cloud.write", ActionConfirmExplicitDanger, []string{"route_id"}, ""),
		newActionDef("cloud.service.create", "发布内网服务", "在云端发布内网服务记录。", ActionScopeCloud, ActionAccessWrite, ActionRiskL2, "tenant_resource", "cloud.write", "mynet.cloud.write", ActionConfirmInline, []string{"service_name", "service_address", "service_port"}, ""),
		newActionDef("cloud.service.delete", "删除内网服务", "删除指定云端内网服务。", ActionScopeCloud, ActionAccessWrite, ActionRiskL3, "tenant_resource", "cloud.write", "mynet.cloud.write", ActionConfirmExplicitDanger, []string{"service_id"}, ""),
		newActionDef("cloud.service.share_with_friends", "分享服务给好友", "将指定内网服务分享给好友列表。", ActionScopeCloud, ActionAccessWrite, ActionRiskL2, "tenant_resource", "cloud.write", "mynet.cloud.write", ActionConfirmInline, []string{"service_id", "friend_ids"}, ""),
		newActionDef("cloud.proxy_exit.update", "更新域名加速出口白名单", "更新节点域名加速出口模式（仅支持 self_only 或 friends，禁止公开共享）。", ActionScopeCloud, ActionAccessWrite, ActionRiskL3, "node_id", "cloud.write", "mynet.cloud.write", ActionConfirmExplicitDanger, []string{"node_id", "mode", "friend_ids"}, ""),
		newActionDef("cloud.proxy_exit.revoke", "撤销域名加速出口许可", "撤销指定节点的全部代理出口许可。", ActionScopeCloud, ActionAccessWrite, ActionRiskL3, "node_id", "cloud.write", "mynet.cloud.write", ActionConfirmExplicitDanger, []string{"node_id"}, ""),
		newActionDef("cloud.friend.approve_request", "同意好友申请", "同意收到的好友申请。", ActionScopeCloud, ActionAccessWrite, ActionRiskL2, "tenant_resource", "cloud.write", "mynet.cloud.write", ActionConfirmInline, []string{"request_id"}, ""),
		newActionDef("cloud.friend.reject_request", "拒绝好友申请", "拒绝收到的好友申请。", ActionScopeCloud, ActionAccessWrite, ActionRiskL2, "tenant_resource", "cloud.write", "mynet.cloud.write", ActionConfirmInline, []string{"request_id"}, ""),
		newActionDef("cloud.friend.remove", "解除好友关系", "解除与指定用户的好友关系。", ActionScopeCloud, ActionAccessWrite, ActionRiskL3, "tenant_resource", "cloud.write", "mynet.cloud.write", ActionConfirmExplicitDanger, []string{"friend_user_id"}, ""),
		newActionDef("cloud.ip_pool.allocate", "申请 IP 资源段", "在当前网络区申请新的 IP 资源段。", ActionScopeCloud, ActionAccessWrite, ActionRiskL2, "tenant_resource", "cloud.write", "mynet.cloud.write", ActionConfirmInline, []string{"group_count", "prefer_continuous"}, ""),
		newActionDef("cloud.ip_pool.release", "释放 IP 资源段", "释放指定序号的 IP 资源段。", ActionScopeCloud, ActionAccessWrite, ActionRiskL3, "tenant_resource", "cloud.write", "mynet.cloud.write", ActionConfirmExplicitDanger, []string{"sequence"}, ""),
		newActionDef("cloud.tenant.switch", "切换活动网络区", "切换当前登录账号的活动租户/网络区。", ActionScopeCloud, ActionAccessWrite, ActionRiskL2, "tenant_resource", "cloud.write", "mynet.cloud.write", ActionConfirmExpandedImpact, []string{"tenant_id"}, ""),
		newActionDef("cloud.utc_relay.update", "更新个人加密中转配置", "更新个人 UTC 加密中转 Edge 的开关、可见范围、带宽或配对上限。", ActionScopeCloud, ActionAccessWrite, ActionRiskL2, "tenant_resource", "cloud.write", "mynet.cloud.write", ActionConfirmInline, []string{"edge_id", "enabled", "visibility"}, ""),
		newActionDef("cloud.utc_relay.delete", "撤销个人加密中转", "撤销并下线指定个人 UTC 加密中转 Edge。", ActionScopeCloud, ActionAccessWrite, ActionRiskL3, "tenant_resource", "cloud.write", "mynet.cloud.write", ActionConfirmExplicitDanger, []string{"edge_id"}, ""),
	}
	return defs
}

var (
	mcpActionByID   map[string]ActionDefinition
	mcpActionByTool map[string]ActionDefinition
)

func init() {
	mcpActionByID = make(map[string]ActionDefinition, len(mcpActionRegistry))
	mcpActionByTool = make(map[string]ActionDefinition, len(mcpActionRegistry))
	for _, def := range mcpActionRegistry {
		mcpActionByID[def.ActionID] = def
		if def.MCPToolName != "" {
			// 混合工具（mynet_manage_exit_domains / manage_network_monitor）以写分支作为主工具投影，并标注 read_action_id/write_action_id。
			if existing, ok := mcpActionByTool[def.MCPToolName]; !ok || (existing.Access == ActionAccessRead && def.Access == ActionAccessWrite) {
				mcpActionByTool[def.MCPToolName] = def
			}
		}
	}
}

func projectMCPActionRegistry() []ActionDefinition {
	out := make([]ActionDefinition, len(mcpActionRegistry))
	copy(out, mcpActionRegistry)
	return out
}

func lookupMCPActionByID(actionID string) (ActionDefinition, bool) {
	def, ok := mcpActionByID[strings.TrimSpace(actionID)]
	return def, ok
}

func lookupMCPActionByTool(toolName string) (ActionDefinition, bool) {
	def, ok := mcpActionByTool[strings.TrimSpace(toolName)]
	return def, ok
}

func isMCPMutatingTool(name string) bool {
	if def, ok := lookupMCPActionByTool(name); ok {
		return def.Access == ActionAccessWrite || def.Access == ActionAccessHybrid
	}
	return mcpMutatingTools[name]
}

func cloneMCPArgs(args map[string]any) map[string]any {
	if args == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(args))
	for k, v := range args {
		out[k] = v
	}
	return out
}

func resolveMCPAction(name string, args map[string]any) (ActionResolution, *actionResolveError) {
	rawName := strings.TrimSpace(name)
	if rawName == "" {
		return ActionResolution{}, &actionResolveError{Code: "unknown_action", Message: "工具或动作名不能为空"}
	}
	cloned := cloneMCPArgs(args)

	// 1. 优先按旧 MCP 工具名解析（兼容外部 MCP 客户端与旧工具映射）
	if def, ok := lookupMCPActionByTool(rawName); ok {
		return resolveLegacyMCPTool(def, cloned)
	}

	// 2. 按规范 action_id 解析
	if def, ok := lookupMCPActionByID(rawName); ok {
		return resolveCanonicalActionID(def, cloned)
	}

	return ActionResolution{}, &actionResolveError{
		Code:    "unknown_action",
		Message: fmt.Sprintf("未知工具或动作：%s", rawName),
	}
}

func resolveLegacyMCPTool(def ActionDefinition, args map[string]any) (ActionResolution, *actionResolveError) {
	switch def.MCPToolName {
	case "mynet_manage_exit_domains":
		act := strings.ToLower(strings.TrimSpace(anyToString(args["action"])))
		switch act {
		case "list":
			readDef, _ := lookupMCPActionByID("local.accel.domains.list")
			return ActionResolution{
				ActionID:   readDef.ActionID,
				ToolName:   "mynet_manage_exit_domains",
				Access:     ActionAccessRead,
				RiskLevel:  readDef.RiskLevel,
				IsMutating: false,
				Args:       args,
				Definition: readDef,
			}, nil
		case "add", "remove":
			writeDef, _ := lookupMCPActionByID("local.accel.domains.manage")
			return ActionResolution{
				ActionID:   writeDef.ActionID,
				ToolName:   "mynet_manage_exit_domains",
				Access:     ActionAccessWrite,
				RiskLevel:  writeDef.RiskLevel,
				IsMutating: true,
				Args:       args,
				Definition: writeDef,
			}, nil
		default:
			return ActionResolution{}, &actionResolveError{
				Code:    "invalid_action_branch",
				Message: "action 仅支持 list、add 或 remove",
			}
		}

	case "manage_network_monitor":
		if _, hasEnabled := args["enabled"]; hasEnabled {
			writeDef, _ := lookupMCPActionByID("network.monitor.configure")
			return ActionResolution{
				ActionID:   writeDef.ActionID,
				ToolName:   "manage_network_monitor",
				Access:     ActionAccessWrite,
				RiskLevel:  writeDef.RiskLevel,
				IsMutating: true,
				Args:       args,
				Definition: writeDef,
			}, nil
		}
		readDef, _ := lookupMCPActionByID("network.monitor.get")
		return ActionResolution{
			ActionID:   readDef.ActionID,
			ToolName:   "manage_network_monitor",
			Access:     ActionAccessRead,
			RiskLevel:  readDef.RiskLevel,
			IsMutating: false,
			Args:       args,
			Definition: readDef,
		}, nil
	}

	return ActionResolution{
		ActionID:   def.ActionID,
		ToolName:   def.MCPToolName,
		Access:     def.Access,
		RiskLevel:  def.RiskLevel,
		IsMutating: def.Access == ActionAccessWrite || def.Access == ActionAccessHybrid,
		Args:       args,
		Definition: def,
	}, nil
}

func resolveCanonicalActionID(def ActionDefinition, args map[string]any) (ActionResolution, *actionResolveError) {
	switch def.ActionID {
	case "local.accel.domains.list":
		args["action"] = "list"
		return ActionResolution{
			ActionID:   def.ActionID,
			ToolName:   "mynet_manage_exit_domains",
			Access:     ActionAccessRead,
			RiskLevel:  def.RiskLevel,
			IsMutating: false,
			Args:       args,
			Definition: def,
		}, nil

	case "local.accel.domains.manage":
		act := strings.ToLower(strings.TrimSpace(anyToString(args["action"])))
		if act != "add" && act != "remove" {
			return ActionResolution{}, &actionResolveError{
				Code:    "invalid_action_branch",
				Message: "local.accel.domains.manage 仅支持 action=add 或 remove",
			}
		}
		args["action"] = act
		return ActionResolution{
			ActionID:   def.ActionID,
			ToolName:   "mynet_manage_exit_domains",
			Access:     ActionAccessWrite,
			RiskLevel:  def.RiskLevel,
			IsMutating: true,
			Args:       args,
			Definition: def,
		}, nil

	case "network.monitor.get":
		if _, hasEnabled := args["enabled"]; hasEnabled {
			return ActionResolution{}, &actionResolveError{
				Code:    "invalid_action_branch",
				Message: "network.monitor.get 为只读动作，修改策略请调用 network.monitor.configure",
			}
		}
		return ActionResolution{
			ActionID:   def.ActionID,
			ToolName:   "manage_network_monitor",
			Access:     ActionAccessRead,
			RiskLevel:  def.RiskLevel,
			IsMutating: false,
			Args:       args,
			Definition: def,
		}, nil

	case "network.monitor.configure":
		if _, hasEnabled := args["enabled"]; !hasEnabled {
			return ActionResolution{}, &actionResolveError{
				Code:    "invalid_action_branch",
				Message: "network.monitor.configure 需要显式传入 enabled 布尔值",
			}
		}
		return ActionResolution{
			ActionID:   def.ActionID,
			ToolName:   "manage_network_monitor",
			Access:     ActionAccessWrite,
			RiskLevel:  def.RiskLevel,
			IsMutating: true,
			Args:       args,
			Definition: def,
		}, nil

	case "local.repair.apply_config":
		args["action_id"] = "apply-config"
		return ActionResolution{ActionID: def.ActionID, ToolName: "run_local_repair", Access: ActionAccessWrite, RiskLevel: def.RiskLevel, IsMutating: true, Args: args, Definition: def}, nil
	case "local.repair.refresh_routes":
		args["action_id"] = "refresh-routes"
		return ActionResolution{ActionID: def.ActionID, ToolName: "run_local_repair", Access: ActionAccessWrite, RiskLevel: def.RiskLevel, IsMutating: true, Args: args, Definition: def}, nil
	case "local.repair.restart_gnb":
		args["action_id"] = "restart-gnb"
		return ActionResolution{ActionID: def.ActionID, ToolName: "run_local_repair", Access: ActionAccessWrite, RiskLevel: def.RiskLevel, IsMutating: true, Args: args, Definition: def}, nil
	case "local.repair.restart_wireguard":
		args["action_id"] = "restart-wireguard"
		return ActionResolution{ActionID: def.ActionID, ToolName: "run_local_repair", Access: ActionAccessWrite, RiskLevel: def.RiskLevel, IsMutating: true, Args: args, Definition: def}, nil
	}

	if def.MCPToolName == "" {
		return ActionResolution{}, &actionResolveError{
			Code:    "unsupported_action",
			Message: fmt.Sprintf("动作 %s 不在本机 MCP 执行面内，请通过对应入口操作", def.ActionID),
		}
	}

	return ActionResolution{
		ActionID:   def.ActionID,
		ToolName:   def.MCPToolName,
		Access:     def.Access,
		RiskLevel:  def.RiskLevel,
		IsMutating: def.Access == ActionAccessWrite || def.Access == ActionAccessHybrid,
		Args:       args,
		Definition: def,
	}, nil
}
