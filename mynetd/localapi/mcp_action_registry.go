package localapi

import (
	_ "embed"
	"encoding/json"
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

// Generated from CTL by project_actions.py --write, verified by the contract gate.
//
//go:embed action_registry.generated.json
var actionProjection []byte

var mcpActionRegistry = loadActionProjection()

func loadActionProjection() []ActionDefinition {
	var actions []ActionDefinition
	if err := json.Unmarshal(actionProjection, &actions); err != nil {
		panic(err)
	}
	return actions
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
			if _, valid := args["enabled"].(bool); !valid {
				return ActionResolution{}, &actionResolveError{Code: "invalid_action_branch", Message: "enabled 必须是布尔值"}
			}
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
		if _, valid := args["enabled"].(bool); !valid {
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
