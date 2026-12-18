package localapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	mcpImplementationVersion = "1.1.0"
	mcpProtocolVersion       = "2024-11-05"
	mcpMaxBodyBytes          = 1 << 20 // 1 MiB
	mcpRateLimitPerMin       = 60
	mcpMutatePerMin          = 20
	mcpServerInstructions    = "MyNet 本机服务严格遵循以下安全与合规红线：" +
		"1) 严禁读取、索取、输出或外传任何节点私钥、PEM 密钥、密码或 Token；" +
		"2) 严禁讨论或辅助任何翻墙、梯子、GFW、科学上网或绕过网络监管的内容，本产品仅提供合规私有加密组网与面向学习及 AI 研发场景的域名加速；" +
		"3) 仅用于 MyNet 设备管理、共享目录、学习/AI 域名加速与网络排障，拒绝无关话题与越权操作；" +
		"4) 向用户回复时一律使用工具的短中文名（title），不要暴露底层英文函数名；" +
		"5) 远程安装、设置网关或破坏性变更前必须先收集完整信息并完成只读机器检查，由用户确认后再执行，严禁拷贝本机 credential.json。"
)

var mcpMutatingTools = map[string]bool{
	"cancel_task": true, "manage_network_monitor": true, "clear_network_history": true, "remote_upgrade": true, "rollback_operation": true,
	"set_local_acceleration":    true,
	"set_local_utc_relay":       true,
	"run_local_repair":          true,
	"mynet_manage_exit_domains": true,
	"mynet_write_share_file":    true,
	"set_upgrade_config":        true,
	"run_upgrade":               true,
	"node_create":               true,
	"node_issue_claim_token":    true,
	"node_claim":                true,
	"config_use":                true,
	"set_gateway_proxy":         true,
	"remote_deploy_node":        true,
	"remote_set_gateway_dns":    true,
	"remote_deploy_openwrt":     true,
	"apply_network_tuning":      true,
	"contribute_kb_case":        true,
}

type mcpRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpRPCResponse struct {
	JSONRPC string       `json:"jsonrpc"`
	ID      any          `json:"id,omitempty"`
	Result  any          `json:"result,omitempty"`
	Error   *mcpRPCError `json:"error,omitempty"`
}

type mcpRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpToolDef struct {
	Name               string         `json:"name"`
	Title              string         `json:"title,omitempty"`
	Description        string         `json:"description"`
	InputSchema        map[string]any `json:"inputSchema"`
	ActionID           string         `json:"action_id,omitempty"`
	ActionVersion      string         `json:"action_version,omitempty"`
	Access             string         `json:"access,omitempty"`
	RiskLevel          string         `json:"risk_level,omitempty"`
	Scope              string         `json:"scope,omitempty"`
	TargetBinding      string         `json:"target_binding,omitempty"`
	ConfirmationPolicy string         `json:"confirmation_policy,omitempty"`
	ReadActionID       string         `json:"read_action_id,omitempty"`
	WriteActionID      string         `json:"write_action_id,omitempty"`
}

// mcpToolShortTitles 为全部工具定义统一短中文名（对外展示与描述组织均使用短中文名，不向用户暴露英文函数名）。
var mcpToolShortTitles = map[string]string{
	"get_local_status":                "查看本机状态",
	"get_local_acceleration_status":   "查看域名加速状态",
	"set_local_acceleration":          "开关本机域名加速",
	"get_local_utc_relay_status":      "查看个人加密中转状态",
	"set_local_utc_relay":             "启停个人加密中转",
	"get_local_remote_monitor_policy": "查看远程指令策略",
	"get_local_logs":                  "查看本机运行日志",
	"run_local_check":                 "运行本机健康检查",
	"run_local_parity":                "检查对端配置一致性",
	"run_local_repair":                "执行本机网络修复",
	"mynet_list_devices":              "查看组网设备列表",
	"mynet_manage_exit_domains":       "管理自定义分流域名",
	"mynet_list_share_files":          "浏览共享目录文件",
	"mynet_read_share_file":           "读取共享目录文件",
	"mynet_write_share_file":          "写入共享目录文件",
	"get_upgrade_status":              "查看版本与更新状态",
	"check_upgrade":                   "检查可用更新",
	"set_upgrade_config":              "修改自动更新策略",
	"run_upgrade":                     "执行版本升级",
	"auth_status":                     "检查云端登录状态",
	"node_list":                       "查看云端节点列表",
	"node_create":                     "新建云端节点",
	"node_issue_claim_token":          "签发一次性认领凭证",
	"node_claim":                      "认领并绑定节点",
	"config_use":                      "切换节点配置上下文",
	"get_remote_install_plan":         "查询远端安装方案",
	"get_gateway_proxy":               "查看旁路网关分流策略",
	"set_gateway_proxy":               "配置旁路网关分流策略",
	"remote_deploy_node":              "远程安装 Linux 节点",
	"remote_set_gateway_dns":          "远程设置网关与 DNS",
	"remote_deploy_openwrt":           "远程安装 OpenWrt 路由器",
	"remote_check_health":             "检查远程节点健康",
	"network_health_audit":            "批量巡检整网节点与延迟矩阵",
	"diagnose_network_tuning":         "排查网络与调优建议",
	"apply_network_tuning":            "执行网络调优与修复",
	"contribute_kb_case":              "沉淀排障经验到知识库",
}

var mcpRepairActionArgv = map[string][]string{
	"apply-config":      {"apply", "--active", "--auto"},
	"refresh-routes":    {"config", "sync"},
	"restart-gnb":       {"service", "restart", "gnb"},
	"restart-wireguard": {"service", "restart", "wireguard"},
}

func (s *Server) registerMCPRoutes() {
	s.mux.HandleFunc("/mcp", s.handleMCP)
}

func mcpToolDefinitions() []mcpToolDef {
	defs := []mcpToolDef{
		{
			Name:        "get_local_status",
			Description: "读取本机 mynetd 状态、网关连接态、节点运行态与 UTC 加速状态（只读）。",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "get_local_acceleration_status",
			Description: "读取本机 PC 加速开关、DNS hook 运行态与出口探测状态（只读）。",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "set_local_acceleration",
			Description: "开启或关闭本机 PC 加速与 DNS 分流（自动保存并 apply，关闭时恢复系统 DNS 与路由）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"enabled":     map[string]any{"type": "boolean", "description": "true=开启加速；false=关闭加速并恢复系统 DNS"},
					"dns_enabled": map[string]any{"type": "boolean", "description": "可选：开启加速时是否同步开启 DNS hook"},
				},
				"required": []string{"enabled"},
			},
		},
		{
			Name:        "get_local_utc_relay_status",
			Description: "读取本机个人 UTC 加密中转（utc-edge）运行状态与端口（只读，不含敏感指纹）。",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "set_local_utc_relay",
			Description: "启动或暂停本机个人 UTC 加密中转进程（utc-edge）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"enabled": map[string]any{"type": "boolean", "description": "true=启动本机中转；false=暂停本机中转"},
				},
				"required": []string{"enabled"},
			},
		},
		{
			Name:        "get_local_remote_monitor_policy",
			Description: "读取本机远程监控与云端指令接收（accept_remote_commands）策略开关（只读）。",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "get_local_logs",
			Description: "读取本机最近运行事件与 mynetd/gnb 日志尾部（只读，最多 100 行）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"lines": map[string]any{"type": "integer", "description": "日志行数（默认 50，上限 100）"},
				},
			},
		},
		{
			Name:        "run_local_check",
			Description: "执行只读健康检查 mynet check，核对系统能力、网关、密钥权限与驱动一致性。",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "run_local_parity",
			Description: "执行只读对端一致性检查 mynet config parity --json，对比 zip/crypto/passcode。",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "run_local_repair",
			Description: "执行本机白名单内的网络修复动作（apply-config / refresh-routes / restart-gnb / restart-wireguard）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action_id": map[string]any{
						"type":        "string",
						"enum":        []string{"apply-config", "refresh-routes", "restart-gnb", "restart-wireguard"},
						"description": "白名单修复动作 ID",
					},
				},
				"required": []string{"action_id"},
			},
		},
		{
			Name:        "mynet_list_devices",
			Description: "读取本机当前节点状态与已缓存的关联对端设备名称列表（只读）。",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "mynet_manage_exit_domains",
			Description: "查看、添加或移除本机单出口自定义加速域名（action: list | add | remove）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action": map[string]any{"type": "string", "enum": []string{"list", "add", "remove"}},
					"domain": map[string]any{"type": "string", "description": "add/remove 时必填的目标域名，例如 youtube.com"},
				},
				"required": []string{"action"},
			},
		},
		{
			Name:        "mynet_list_share_files",
			Description: "列出本机已授权共享目录内的文件与子目录（只读，严格禁止越权访问目录外路径）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"subpath": map[string]any{"type": "string", "description": "相对共享根目录的子路径，留空表示根目录"},
				},
			},
		},
		{
			Name:        "mynet_read_share_file",
			Description: "读取本机已授权共享目录内的文本文件内容（上限 64KB，严禁路径遍历）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{"type": "string", "description": "相对共享根目录的文件路径"},
				},
				"required": []string{"path"},
			},
		},
		{
			Name:        "mynet_write_share_file",
			Description: "向本机已开启的授权共享目录写入文本文件（严禁路径遍历；共享未启用时拒绝写入）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":    map[string]any{"type": "string", "description": "相对共享根目录的目标文件路径"},
					"content": map[string]any{"type": "string", "description": "要写入的文本内容（上限 64KB）"},
				},
				"required": []string{"path", "content"},
			},
		},
		{
			Name:        "get_upgrade_status",
			Description: "读取本机当前版本、更新渠道、可用新版本、上次检查结果与回滚观察状态（只读）。",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "check_upgrade",
			Description: "立即向 ctl.mynet.club 检查本机组件是否有可用更新或缺失（只读探测，不替换二进制）。支持 component=all|align|agent|mynet|gnb|utc|tray|tips_kb；其中 gnb 会核对四件套完整性并在 OpenWrt 上自动匹配对应 SDK 系列（23.05/24.10/25.12），align 会按主应用清单检查各子工具是否需要拉齐。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"component": map[string]any{"type": "string", "enum": []string{"all", "align", "agent", "mynet", "gnb", "utc", "tray", "tips_kb"}, "description": "可选：检查范围（默认 all；align 按主应用清单核对所有子工具）"},
				},
			},
		},
		{
			Name:        "set_upgrade_config",
			Description: "修改本机自动升级策略（enabled / channel / mode / check_interval_hours / maintenance_window / pinned_version）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"enabled":              map[string]any{"type": "boolean", "description": "是否启用自动巡检"},
					"channel":              map[string]any{"type": "string", "enum": []string{"stable", "beta", "dev"}, "description": "更新渠道"},
					"mode":                 map[string]any{"type": "string", "enum": []string{"silent", "notify", "manual"}, "description": "升级模式"},
					"check_interval_hours": map[string]any{"type": "integer", "description": "巡检周期（小时）"},
					"maintenance_window":   map[string]any{"type": "string", "description": "静默升级维护窗口，例如 02:00-05:00"},
					"pinned_version":       map[string]any{"type": "string", "description": "锁定版本号（留空表示不锁定）"},
				},
			},
		},
		{
			Name:        "run_upgrade",
			Description: "仅升级或补齐本机组件，不能用于远端升级。禁止以部署或重新认领代替升级。支持 component=all|align|agent|mynet|gnb|utc|tray|tips_kb：gnb 支持首次安装与四件套补齐（OpenWrt 自动匹配 musl 系列）；align 按主应用 release-manifest 或 openwrt-bundle 自动拉齐本机各子工具版本；agent 配套更新 mynet 和 mynetd；all 优先提交 Agent，有 Agent 更新时其余组件延后。agent_queued 仅表示已排队，重连后查询 get_upgrade_status。破坏性操作：必须显式传入 confirm=true 才会执行。",
			InputSchema: map[string]any{
				"additionalProperties": false,
				"type":                 "object",
				"properties": map[string]any{
					"confirm":   map[string]any{"type": "boolean", "description": "必须为 true 以确认执行版本替换与重启"},
					"channel":   map[string]any{"type": "string", "enum": []string{"stable", "beta", "dev"}, "description": "可选：覆盖本次升级渠道"},
					"component": map[string]any{"type": "string", "enum": []string{"all", "align", "agent", "mynet", "gnb", "utc", "tray", "tips_kb"}, "description": "可选：目标组件（默认 all；gnb 支持首次安装与缺件补齐；align 拉齐子工具到主应用版本）"},
				},
				"required": []string{"confirm"},
			},
		},
	}
	defs = append(defs, mcpLifecycleToolDefinitions()...)
	defs = append(defs, mcpRemoteOpsToolDefinitions()...)
	defs = append(defs, mcpRemoteHealthToolDefinitions()...)
	defs = append(defs, mcpNetworkAuditToolDefinitions()...)
	defs = append(defs, mcpKBTroubleshootToolDefinitions()...)
	defs = append(defs, networkDefinitions()...)
	for i := range defs {
		if def, ok := lookupMCPActionByTool(defs[i].Name); ok {
			if defs[i].Title == "" {
				defs[i].Title = def.TitleZH
			}
			defs[i].ActionID = def.ActionID
			defs[i].ActionVersion = def.ActionVersion
			defs[i].Access = string(def.Access)
			defs[i].RiskLevel = string(def.RiskLevel)
			defs[i].Scope = string(def.Scope)
			defs[i].TargetBinding = def.TargetBinding
			defs[i].ConfirmationPolicy = string(def.ConfirmationPolicy)
			if defs[i].Name == "mynet_manage_exit_domains" {
				defs[i].Access = string(ActionAccessHybrid)
				defs[i].ReadActionID = "local.accel.domains.list"
				defs[i].WriteActionID = "local.accel.domains.manage"
			} else if defs[i].Name == "manage_network_monitor" {
				defs[i].Access = string(ActionAccessHybrid)
				defs[i].ReadActionID = "network.monitor.get"
				defs[i].WriteActionID = "network.monitor.configure"
			}
		} else if defs[i].Title == "" {
			if title, ok := mcpToolShortTitles[defs[i].Name]; ok {
				defs[i].Title = title
			}
		}
	}
	return defs
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		// MCP Streamable HTTP 客户端用 `Accept: text/event-stream` 的 GET 打开
		// 服务端→客户端 SSE 流。本服务不推送事件（tools.listChanged=false），
		// 按规范必须回 405 —— 回 200 JSON 会让客户端以为流已建立，断开后
		// 每秒重连一次（实测 1 req/s 的 GET /mcp 直到进程退出）。
		// 不带 SSE 的 GET 仍是人类/健康检查用的元数据探针，保持 200。
		if acceptsEventStream(r) {
			w.Header().Set("Allow", http.MethodPost)
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{
				"success": false,
				"message": "SSE stream not supported; use POST for MCP JSON-RPC",
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"name":                    "mynet-local-mcp",
			"protocolVersion":         mcpProtocolVersion,
			"transport":               "streamable-http",
			"tools_count":             len(mcpToolDefinitions()),
			"version":                 mcpImplementationVersion,
			"action_registry_version": mcpActionRegistryVersion,
			"actions_count":           len(mcpActionRegistry),
		})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "GET|POST only"})
		return
	}
	if ok, retry := s.rateLimiter().Allow("mcp:all", mcpRateLimitPerMin, time.Minute); !ok {
		writeRateLimited(w, retry, "MCP 请求过于频繁，请稍后再试")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, mcpMaxBodyBytes)
	var req mcpRPCRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, mcpRPCResponse{
			JSONRPC: "2.0",
			Error:   &mcpRPCError{Code: -32700, Message: "invalid json: " + err.Error()},
		})
		return
	}

	var id any
	if len(req.ID) > 0 && string(bytes.TrimSpace(req.ID)) != "null" {
		_ = json.Unmarshal(req.ID, &id)
	}

	// JSON-RPC notifications have no id and expect 202/204 without body.
	if strings.HasPrefix(req.Method, "notifications/") && id == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	resp := s.dispatchMCP(req, id, r.Header.Get("Origin")+"|"+r.UserAgent())
	writeJSON(w, http.StatusOK, resp)
}

// acceptsEventStream 判断请求是否在要求服务端 SSE 流（MCP Streamable HTTP 的 GET）。
func acceptsEventStream(r *http.Request) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream")
}

func (s *Server) dispatchMCP(req mcpRPCRequest, id any, owner string) mcpRPCResponse {
	switch req.Method {
	case "initialize":
		return mcpRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result: map[string]any{
				"protocolVersion": mcpProtocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    "mynet-local-mcp",
					"version": mcpImplementationVersion,
				},
				"instructions": mcpServerInstructions,
			},
		}
	case "ping":
		return mcpRPCResponse{JSONRPC: "2.0", ID: id, Result: map[string]any{}}
	case "tools/list":
		return mcpRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result:  map[string]any{"tools": mcpToolDefinitions()},
		}
	case "actions/list":
		return mcpRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result: map[string]any{
				"schema_version":   mcpActionSchemaVersion,
				"registry_version": mcpActionRegistryVersion,
				"actions":          projectMCPActionRegistry(),
			},
		}
	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			return mcpRPCResponse{
				JSONRPC: "2.0",
				ID:      id,
				Error:   &mcpRPCError{Code: -32602, Message: "tool name required"},
			}
		}
		if params.Arguments == nil {
			params.Arguments = map[string]any{}
		}
		resolved, resolveErr := resolveMCPAction(params.Name, params.Arguments)
		if resolveErr != nil {
			raw, _ := json.Marshal(map[string]any{
				"error":     resolveErr.Message,
				"code":      resolveErr.Code,
				"action_id": params.Name,
			})
			text := redactSecretsString(string(raw))
			return mcpRPCResponse{
				JSONRPC: "2.0",
				ID:      id,
				Result: map[string]any{
					"content": []map[string]any{
						{"type": "text", "text": text},
					},
					"structuredContent": map[string]any{
						"error":     resolveErr.Message,
						"code":      resolveErr.Code,
						"action_id": params.Name,
					},
					"isError": true,
				},
			}
		}
		if resolved.IsMutating {
			if ok, retry := s.rateLimiter().Allow("mcp:mutate", mcpMutatePerMin, time.Minute); !ok {
				return mcpRPCResponse{
					JSONRPC: "2.0",
					ID:      id,
					Error:   &mcpRPCError{Code: -32029, Message: fmt.Sprintf("写操作频率超限，请在 %d 秒后重试", retry)},
				}
			}
		}
		if networkTool(resolved.ToolName) || resolved.ToolName == "apply_network_tuning" || resolved.ToolName == "network_health_audit" {
			resolved.Args["_owner"] = owner
		}
		out, isErr := s.executeMCPToolResolved(resolved.ToolName, resolved.Args)
		raw, _ := json.Marshal(redactSecretsValue(out))
		maxChars := 4000
		if resolved.ToolName == "network_health_audit" {
			maxChars = 12000
		}
		text := redactSecretsString(string(raw))
		if resolved.ToolName == "network_health_audit" || resolved.ToolName == "remote_check_health" {
			text = compactHealthResult(text, maxChars)
		} else if resolved.ToolName == "contribute_kb_case" && len(text) > 64000 {
			text = `{"error":"案例过长，无法完整预览，请缩短至 64 KB 以内"}`
			isErr = true
		} else if !networkTool(resolved.ToolName) && resolved.ToolName != "contribute_kb_case" {
			text = truncateMCPText(text, maxChars)
		}
		var structured map[string]any
		_ = json.Unmarshal([]byte(text), &structured)
		result := map[string]any{
			"content": []map[string]any{
				{"type": "text", "text": text},
			},
			"isError": isErr,
		}
		if structured != nil {
			result["structuredContent"] = structured
		}
		return mcpRPCResponse{JSONRPC: "2.0", ID: id, Result: result}
	default:
		return mcpRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &mcpRPCError{Code: -32601, Message: "method not found: " + req.Method},
		}
	}
}

// Reject malformed scopes before they can silently become an all-component run.
func upgradeToolArgs(args map[string]any) (string, string, error) {
	for key := range args {
		switch key {
		case "component", "channel", "confirm":
		default:
			return "", "", fmt.Errorf("本机升级不接受远端目标或额外参数，禁止用部署或重新认领代替远端升级")
		}
	}
	var component, channel string
	if raw, ok := args["component"]; ok {
		component, _ = raw.(string)
		component = strings.ToLower(strings.TrimSpace(component))
		switch component {
		case "agent", "mynet", "all", "align", "gnb", "utc", "tray", "tips_kb":
		default:
			return "", "", fmt.Errorf("component 仅支持 all、align、agent、mynet、gnb、utc、tray、tips_kb；Lite 和 Desktop 安装包不属于本机组件")
		}
	}
	if raw, ok := args["channel"]; ok {
		channel, _ = raw.(string)
		channel = strings.ToLower(strings.TrimSpace(channel))
		switch channel {
		case "stable", "beta", "dev":
		default:
			return "", "", fmt.Errorf("channel 仅支持 stable、beta、dev")
		}
	}
	return component, channel, nil
}

func (s *Server) executeMCPTool(name string, args map[string]any) (any, bool) {
	resolved, resolveErr := resolveMCPAction(name, args)
	if resolveErr != nil {
		return map[string]any{
			"error":     resolveErr.Message,
			"code":      resolveErr.Code,
			"action_id": name,
		}, true
	}
	return s.executeMCPToolResolved(resolved.ToolName, resolved.Args)
}

func (s *Server) executeMCPToolResolved(name string, args map[string]any) (any, bool) {
	if args == nil {
		args = map[string]any{}
	}
	if networkTool(name) {
		return s.networkCall(name, args)
	}
	switch name {
	case "get_local_status":
		statusData, _ := s.callLocalJSON(http.MethodGet, "/api/v1/status", nil)
		nodeData, _ := s.callLocalJSON(http.MethodGet, "/api/v1/node-status", nil)
		utcData, _ := s.callLocalJSON(http.MethodGet, "/api/v1/utc/status", nil)
		return map[string]any{
			"status":      statusData,
			"node_status": nodeData,
			"utc":         utcData,
		}, false

	case "get_local_acceleration_status":
		data, err := s.callLocalJSON(http.MethodGet, "/api/v1/acceleration/status", nil)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		return data, false

	case "set_local_acceleration":
		enabled, ok := args["enabled"].(bool)
		if !ok {
			return map[string]any{"error": "enabled (boolean) required"}, true
		}
		currentRaw, err := s.callLocalJSON(http.MethodGet, "/api/v1/acceleration", nil)
		if err != nil {
			currentRaw = map[string]any{}
		}
		cfg, _ := currentRaw.(map[string]any)
		if cfg == nil {
			cfg = map[string]any{}
		}
		dnsEnabled := false
		if enabled {
			if v, has := args["dns_enabled"].(bool); has {
				dnsEnabled = v
			} else if cur, has := cfg["dns_enabled"].(bool); has {
				dnsEnabled = cur
			} else {
				dnsEnabled = true
			}
		}
		cfg["enabled"] = enabled
		cfg["dns_enabled"] = dnsEnabled
		if _, err := s.callLocalJSON(http.MethodPut, "/api/v1/acceleration", cfg); err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		if _, err := s.callLocalJSON(http.MethodPost, "/api/v1/acceleration/apply", map[string]any{}); err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		return map[string]any{
			"success":     true,
			"enabled":     enabled,
			"dns_enabled": dnsEnabled,
			"message":     "本机加速配置已保存并应用",
		}, false

	case "get_local_utc_relay_status":
		data, err := s.callLocalJSON(http.MethodGet, "/api/v1/utc/relay/status", nil)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		if m, ok := data.(map[string]any); ok {
			delete(m, "spki_sha256")
			return m, false
		}
		return data, false

	case "set_local_utc_relay":
		enabled, ok := args["enabled"].(bool)
		if !ok {
			return map[string]any{"error": "enabled (boolean) required"}, true
		}
		data, err := s.callLocalJSON(http.MethodPut, "/api/v1/utc/relay/toggle", map[string]any{"enabled": enabled})
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		return map[string]any{"success": true, "enabled": enabled, "data": data}, false

	case "get_local_remote_monitor_policy":
		data, err := s.callLocalJSON(http.MethodGet, "/api/v1/policy/remote-monitor", nil)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		return data, false

	case "get_local_logs":
		lines := 50
		if raw, ok := args["lines"].(float64); ok {
			n := int(raw)
			if n < 10 {
				n = 10
			}
			if n > 100 {
				n = 100
			}
			lines = n
		}
		data, err := s.callLocalJSON(http.MethodGet, fmt.Sprintf("/api/v1/logs?lines=%d", lines), nil)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		return data, false

	case "run_local_check":
		return s.runMCPOps([]string{"check"})

	case "run_local_parity":
		return s.runMCPOps([]string{"config", "parity", "--json"})

	case "run_local_repair":
		actionID, _ := args["action_id"].(string)
		argv, ok := mcpRepairActionArgv[strings.TrimSpace(actionID)]
		if !ok {
			return map[string]any{"error": "unsupported repair action_id: " + actionID}, true
		}
		res, isErr := s.runMCPOps(argv)
		if isErr {
			return res, true
		}
		return map[string]any{"success": true, "action_id": actionID, "result": res}, false

	case "mynet_list_devices":
		nodeData, _ := s.callLocalJSON(http.MethodGet, "/api/v1/node-status", nil)
		namesData, _ := s.callLocalJSON(http.MethodGet, "/api/v1/peers/names", nil)
		return map[string]any{
			"local_node": nodeData,
			"peer_names": namesData,
		}, false

	case "mynet_manage_exit_domains":
		action, _ := args["action"].(string)
		action = strings.TrimSpace(strings.ToLower(action))
		if action == "list" {
			data, err := s.callLocalJSON(http.MethodGet, "/api/v1/acceleration/domains", nil)
			if err != nil {
				return map[string]any{"error": err.Error()}, true
			}
			return data, false
		}
		domainVal, _ := args["domain"].(string)
		domainVal = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domainVal), "."))
		if domainVal == "" {
			return map[string]any{"error": "domain is required for add/remove"}, true
		}
		currentRaw, err := s.callLocalJSON(http.MethodGet, "/api/v1/acceleration", nil)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		cfg, _ := currentRaw.(map[string]any)
		if cfg == nil {
			cfg = map[string]any{}
		}
		existing := toStringSlice(cfg["custom_domains"])
		next := make([]string, 0, len(existing)+1)
		found := false
		for _, item := range existing {
			norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(item), "."))
			if norm == "" {
				continue
			}
			if norm == domainVal {
				found = true
				if action == "remove" {
					continue
				}
			}
			next = append(next, norm)
		}
		if action == "add" && !found {
			next = append(next, domainVal)
		} else if action != "add" && action != "remove" {
			return map[string]any{"error": "action must be list, add, or remove"}, true
		}
		cfg["custom_domains"] = next
		if _, err := s.callLocalJSON(http.MethodPut, "/api/v1/acceleration", cfg); err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		return map[string]any{
			"success":        true,
			"action":         action,
			"domain":         domainVal,
			"custom_domains": next,
		}, false

	case "mynet_list_share_files":
		cfg := s.readLocalShareConfig()
		subpath, _ := args["subpath"].(string)
		target, err := safeSharePath(cfg.Path, subpath)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		entries, err := os.ReadDir(target)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		files := make([]map[string]any, 0, len(entries))
		for _, e := range entries {
			info, _ := e.Info()
			var size int64
			if info != nil {
				size = info.Size()
			}
			files = append(files, map[string]any{
				"name":   e.Name(),
				"is_dir": e.IsDir(),
				"size":   size,
			})
		}
		return map[string]any{"root": cfg.Path, "subpath": subpath, "entries": files}, false

	case "mynet_read_share_file":
		cfg := s.readLocalShareConfig()
		rel, _ := args["path"].(string)
		if strings.TrimSpace(rel) == "" {
			return map[string]any{"error": "path is required"}, true
		}
		target, err := safeSharePath(cfg.Path, rel)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		f, err := os.Open(target)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, 64*1024))
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		return map[string]any{"path": rel, "bytes": len(raw), "content": string(raw)}, false

	case "mynet_write_share_file":
		cfg := s.readLocalShareConfig()
		if !cfg.Enabled {
			return map[string]any{"error": "本机共享文件夹未开启，拒绝写入"}, true
		}
		rel, _ := args["path"].(string)
		content, _ := args["content"].(string)
		if strings.TrimSpace(rel) == "" {
			return map[string]any{"error": "path is required"}, true
		}
		if len(content) > 64*1024 {
			return map[string]any{"error": "content exceeds 64KB limit"}, true
		}
		target, err := safeSharePath(cfg.Path, rel)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		return map[string]any{"success": true, "path": rel, "bytes": len(content)}, false

	case "get_upgrade_status":
		data, err := s.callLocalJSON(http.MethodGet, "/api/v1/upgrade/status", nil)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		return data, false

	case "check_upgrade":
		path := "/api/v1/upgrade/check"
		comp, ch, err := upgradeToolArgs(args)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		if ch != "" {
			return map[string]any{"error": "check_upgrade 使用已配置渠道，请先调用 get_upgrade_status 查看渠道"}, true
		}
		if comp != "" {
			path += "?component=" + comp
		}
		data, err := s.callLocalJSONWithData(http.MethodPost, path, map[string]any{})
		if err != nil {
			if m, ok := data.(map[string]any); ok && len(m) > 0 {
				if states, has := m["component_states"].(map[string]any); has && len(states) > 0 {
					m["partial_error"] = err.Error()
					return m, false
				}
			}
			return map[string]any{"error": err.Error()}, true
		}
		return data, false

	case "set_upgrade_config":
		patch := map[string]any{}
		for _, key := range []string{"enabled", "channel", "mode", "check_interval_hours", "maintenance_window", "pinned_version"} {
			if v, ok := args[key]; ok {
				patch[key] = v
			}
		}
		if len(patch) == 0 {
			return map[string]any{"error": "至少提供一个升级配置字段（enabled/channel/mode/check_interval_hours/maintenance_window/pinned_version）"}, true
		}
		data, err := s.callLocalJSON(http.MethodPut, "/api/v1/upgrade/config", patch)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		return map[string]any{"success": true, "data": data}, false

	case "run_upgrade":
		confirm, _ := args["confirm"].(bool)
		if !confirm {
			cur, _ := s.callLocalJSON(http.MethodGet, "/api/v1/upgrade/status", nil)
			return map[string]any{
				"error":   "run_upgrade 会替换本机二进制并可能重启服务，请向用户确认后显式传入 confirm=true 再执行",
				"current": cur,
			}, true
		}
		comp, ch, err := upgradeToolArgs(args)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		body := map[string]any{}
		if ch != "" {
			body["channel"] = ch
		}
		if comp != "" {
			body["component"] = comp
		}
		data, err := s.callLocalJSON(http.MethodPost, "/api/v1/upgrade/run", body)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		if status, ok := data.(map[string]any); ok && status["last_result"] == "agent_queued" {
			return map[string]any{"success": true, "data": data, "queued": true, "completed": false, "next_tool": "get_upgrade_status", "message": "Agent 已排队，重连后核对版本；其余组件需另行检查。"}, false
		}
		return map[string]any{"success": true, "data": data}, false

	default:
		if out, isErr, handled := s.executeMCPLifecycleTool(name, args); handled {
			return out, isErr
		}
		if out, isErr, handled := s.executeMCPRemoteOpsTool(name, args); handled {
			return out, isErr
		}
		if out, isErr, handled := s.executeMCPRemoteHealthTool(name, args); handled {
			return out, isErr
		}
		if out, isErr, handled := s.executeMCPNetworkAuditTool(name, args); handled {
			return out, isErr
		}
		if out, isErr, handled := s.executeMCPKBTroubleshootTool(name, args); handled {
			return out, isErr
		}
		return map[string]any{"error": "unknown tool: " + name, "code": "unknown_action", "action_id": name}, true
	}
}

func (s *Server) runMCPOps(argv []string) (any, bool) {
	if s.Ops == nil {
		return map[string]any{"error": "executor unavailable"}, true
	}
	out, err := s.Ops(argv)
	if err != nil {
		return map[string]any{"error": err.Error(), "output": out}, true
	}
	return out, false
}

// callLocalJSON reuses existing localapi handlers in-process (preserving configMutation & validation).
func (s *Server) callLocalJSON(method, path string, body any) (any, error) {
	data, err := s.callLocalJSONWithData(method, path, body)
	if err != nil {
		return nil, err
	}
	return data, nil
}

// callLocalJSONWithData 同时保留失败响应中附带的结构化 data（例如部分组件 source_error 时其余组件的检查结果）。
func (s *Server) callLocalJSONWithData(method, path string, body any) (any, error) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, "http://127.0.0.1"+path, reader)
	req.Host = "127.0.0.1"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)

	var env map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		if rec.Code >= 400 {
			return nil, fmt.Errorf("localapi %s %s failed (%d)", method, path, rec.Code)
		}
		return rec.Body.String(), nil
	}
	if okVal, has := env["success"].(bool); has && !okVal {
		msg, _ := env["message"].(string)
		if msg == "" {
			msg, _ = env["error"].(string)
		}
		if msg == "" {
			msg = fmt.Sprintf("localapi %s %s failed (%d)", method, path, rec.Code)
		}
		return env["data"], fmt.Errorf("%s", msg)
	}
	if data, has := env["data"]; has {
		return data, nil
	}
	return env, nil
}

func toStringSlice(raw any) []string {
	switch v := raw.(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func truncateMCPText(s string, maxChars int) string {
	if len(s) <= maxChars {
		return s
	}
	return s[:maxChars] + "…(truncated)"
}

// Preserve a parseable summary when detailed observations exceed the client budget.
func compactHealthResult(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	var data map[string]json.RawMessage
	if err := json.Unmarshal([]byte(text), &data); err != nil {
		return `{"error":"无法解析健康检查结果"}`
	}
	out := map[string]json.RawMessage{"details_truncated": json.RawMessage("true")}
	for _, key := range []string{"error", "overall_status", "summary", "audited_count", "total_discovered", "anomalies_count", "truncated", "checked_at", "channel_used", "hints", "suggested_actions", "anomalies", "nodes"} {
		if value, ok := data[key]; ok {
			out[key] = value
			if b, _ := json.Marshal(out); len(b) > limit {
				delete(out, key)
			}
		}
	}
	raw, _ := json.Marshal(out)
	return string(raw)
}
