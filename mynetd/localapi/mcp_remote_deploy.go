package localapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	remoteDeployCmdTimeout      = 180 * time.Second
	remoteDeployProbeTimeout    = 20 * time.Second
	remoteDeployDownloadTimeout = 120 * time.Second
	remoteDeployMaxArtifactSize = 64 << 20 // 64 MiB 安全上限
)

// remoteExecFunc 执行远端命令的钩子，单测可注入替身而不调用真实 ssh/orb。
type remoteExecFunc func(ctx context.Context, transport, target string, port int, localUser string, stdin string, script string) (string, error)

// remotePushFileFunc 将本机已校验的二进制文件推送到远端路径的钩子。
type remotePushFileFunc func(ctx context.Context, transport, target string, port int, localUser string, data []byte, remotePath string) (string, error)

var (
	mcpRemoteExecOverride remoteExecFunc
	mcpRemotePushOverride remotePushFileFunc
)

var (
	reSafeRemoteTarget = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@:-]{0,127}$`)
	reSafeLocalUser    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]{0,31}$`)
	reSafeNodeName     = regexp.MustCompile(`^[\p{Han}A-Za-z0-9][\p{Han}A-Za-z0-9._-]{2,63}$`)
	reSafeNodeID       = regexp.MustCompile(`^[0-9]{1,32}$`)
	reSafeHex64        = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

type remoteDeployOption struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

type remoteDeployQuestion struct {
	Field          string               `json:"field"`
	Prompt         string               `json:"prompt"`
	InputType      string               `json:"input_type"` // "select" | "text"
	Required       bool                 `json:"required"`
	Default        string               `json:"default,omitempty"`
	Options        []remoteDeployOption `json:"options,omitempty"`
	ValidationHint string               `json:"validation_hint,omitempty"`
}

var reSafeSSHTarget = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]{0,31}@[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$`)

func validateSSHTarget(target string) error {
	trimmed := strings.TrimSpace(target)
	if !strings.Contains(trimmed, "@") {
		return fmt.Errorf("SSH 目标必须明确登录账号与 IP/主机名，格式：账号@IP（例如 arthur@192.168.0.16）")
	}
	if !reSafeSSHTarget.MatchString(trimmed) {
		return fmt.Errorf("SSH 目标格式非法，请使用 账号@IP 或 账号@主机名（例如 arthur@192.168.0.16）")
	}
	return nil
}

func buildSSHKeySetupGuide(target string, port int, openwrt bool, probeErr error) map[string]any {
	portFlag := ""
	if port > 0 && port != 22 {
		portFlag = fmt.Sprintf("-p %d ", port)
	}
	errLower := ""
	if probeErr != nil {
		errLower = strings.ToLower(probeErr.Error())
	}
	reason := "SSH 免密密钥尚未配置或目标主机未信任本机公钥"
	switch {
	case strings.Contains(errLower, "host key verification failed"):
		reason = "目标主机指纹尚未加入本机 known_hosts"
	case strings.Contains(errLower, "connection refused"):
		reason = "目标主机 SSH 端口未开放或 SSH 服务未启动"
	case strings.Contains(errLower, "timed out") || strings.Contains(errLower, "no route to host"):
		reason = "目标主机网络不可达或防火墙拦截了 SSH 端口"
	case strings.Contains(errLower, "sudo:"):
		reason = "SSH 已连上，但远端账号缺少 sudo 免密权限"
	}

	copyCmd := fmt.Sprintf("ssh-copy-id %s%s", portFlag, target)
	if openwrt {
		copyCmd = fmt.Sprintf("cat ~/.ssh/id_ed25519.pub | ssh %s%s 'mkdir -p /etc/dropbear && cat >> /etc/dropbear/authorized_keys && chmod 600 /etc/dropbear/authorized_keys'", portFlag, target)
	}
	commands := []string{
		`# 1. 若本机尚无 SSH 密钥，先生成一把（已有会自动跳过）`,
		`[ -f ~/.ssh/id_ed25519.pub ] || ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519`,
		`# 2. 将本机公钥下发到目标主机（按提示输入一次登录密码即可）`,
		copyCmd,
		`# 3. 验证免密登录是否成功（看到 SSH_OK 即完成）`,
		fmt.Sprintf("ssh -o BatchMode=yes %s%s 'echo SSH_OK'", portFlag, target),
	}
	return map[string]any{
		"reason":     reason,
		"commands":   commands,
		"retry_hint": "请在你的本机终端执行上述快捷命令完成 SSH 密钥配置；看到 SSH_OK 后回复「重试」，小助手将重新探测目标主机。",
	}
}

func validateNodeName(name string) error {
	trimmed := strings.TrimSpace(name)
	if len([]rune(trimmed)) < 3 || len([]rune(trimmed)) > 64 {
		return fmt.Errorf("node_name 长度须在 3..64 个字符之间")
	}
	if !reSafeNodeName.MatchString(trimmed) {
		return fmt.Errorf("node_name 含非法字符（仅允许中文、字母、数字及 ._-，且须以中文/字母/数字开头）")
	}
	return nil
}

func remoteChannelQuestion(channel string) remoteDeployQuestion {
	return remoteDeployQuestion{
		Field: "channel", Prompt: "请选择安装包渠道（默认跟随本机升级渠道）",
		InputType: "select", Default: channel,
		Options: []remoteDeployOption{
			{Value: "stable", Label: "Stable（稳定版）"},
			{Value: "beta", Label: "Beta（预发布版）"},
			{Value: "dev", Label: "Dev（开发测试版）"},
		},
	}
}

func buildMissingRemoteDeployQuestions(transport, target, nodeID, nodeName, channel string, hasChannel, hasEnableGW bool, existingNodes []remoteDeployOption) []remoteDeployQuestion {
	var qs []remoteDeployQuestion
	if transport == "" {
		qs = append(qs, remoteDeployQuestion{
			Field:     "transport",
			Prompt:    "请选择连接目标机的方式",
			InputType: "select",
			Required:  true,
			Default:   "ssh",
			Options: []remoteDeployOption{
				{Value: "ssh", Label: "SSH 远程主机（如 arthur@192.168.0.16）"},
				{Value: "orb", Label: "本机 OrbStack Linux 虚拟机"},
			},
		})
	}
	if target == "" {
		hint := "仅允许字母、数字及 ._@:-（严禁空格、分号、引号、管道符或密码/私钥）"
		if transport == "orb" {
			hint = "OrbStack 虚拟机名称（仅允许字母、数字及 ._-）"
		}
		qs = append(qs, remoteDeployQuestion{
			Field:          "target",
			Prompt:         "请输入目标地址（SSH 格式 user@host 或 OrbStack 虚拟机名）",
			InputType:      "text",
			Required:       true,
			ValidationHint: hint,
		})
	}
	if !hasChannel {
		qs = append(qs, remoteChannelQuestion(channel))
	}
	if nodeID == "" && nodeName == "" {
		if len(existingNodes) > 0 {
			opts := append([]remoteDeployOption{{Value: "", Label: "新建节点（自动创建并认领）"}}, existingNodes...)
			qs = append(qs, remoteDeployQuestion{
				Field:     "node_id",
				Prompt:    "请选择要认领的已有节点（或选「新建节点」）",
				InputType: "select",
				Required:  false,
				Default:   "",
				Options:   opts,
			})
		}
		qs = append(qs, remoteDeployQuestion{
			Field:          "node_name",
			Prompt:         "新建节点名称（若上方已选已有节点可留空）",
			InputType:      "text",
			Required:       len(existingNodes) == 0,
			ValidationHint: "3..64 位，仅允许中文、字母、数字及 ._-",
		})
	}
	if !hasEnableGW {
		qs = append(qs, remoteDeployQuestion{
			Field:     "enable_gateway",
			Prompt:    "是否顺带开启旁路网关模式（安装 nftables、防火墙持久化与转发）？",
			InputType: "select",
			Required:  false,
			Default:   "false",
			Options: []remoteDeployOption{
				{Value: "false", Label: "否，仅安装并加入组网"},
				{Value: "true", Label: "是，同时开启旁路网关模式"},
			},
		})
	}
	return qs
}

func (s *Server) listExistingNodeOptions() []remoteDeployOption {
	raw, isErr := s.mcpNodeList()
	if isErr {
		return nil
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	nodes, ok := m["nodes"].([]map[string]any)
	if !ok {
		if anyNodes, ok2 := m["nodes"].([]any); ok2 {
			var opts []remoteDeployOption
			for _, item := range anyNodes {
				nm, ok3 := item.(map[string]any)
				if !ok3 {
					continue
				}
				id := strings.TrimSpace(anyToString(nm["node_id"]))
				name := strings.TrimSpace(anyToString(nm["node_name"]))
				if id == "" {
					continue
				}
				label := name
				if label == "" {
					label = id
				} else {
					label = fmt.Sprintf("%s (%s)", name, id)
				}
				opts = append(opts, remoteDeployOption{Value: id, Label: label})
				if len(opts) >= 20 {
					break
				}
			}
			return opts
		}
		return nil
	}
	var opts []remoteDeployOption
	for _, nm := range nodes {
		id := strings.TrimSpace(anyToString(nm["node_id"]))
		name := strings.TrimSpace(anyToString(nm["node_name"]))
		if id == "" {
			continue
		}
		label := name
		if label == "" {
			label = id
		} else {
			label = fmt.Sprintf("%s (%s)", name, id)
		}
		opts = append(opts, remoteDeployOption{Value: id, Label: label})
		if len(opts) >= 20 {
			break
		}
	}
	return opts
}

func mcpRemoteDeployToolDefinitions() []mcpToolDef {
	defs := []mcpToolDef{
		{
			Name:        "get_gateway_proxy",
			Description: "读取本机旁路网关 AI 加速策略（role / region / policy / exits / dirty 状态，只读）。",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "set_gateway_proxy",
			Description: "配置并应用本机旁路网关 AI 加速策略（双控写意图 → 自动回写云端 → 自动执行 mynet proxy apply）。破坏性操作：需传 confirm=true。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"enabled": map[string]any{"type": "boolean", "description": "是否启用旁路网关透明 AI 加速"},
					"role": map[string]any{
						"type":        "string",
						"enum":        []string{"client", "server", "both"},
						"description": "代理角色（旁路网关客户端默认 client）",
					},
					"region": map[string]any{
						"type":        "string",
						"enum":        []string{"domestic", "international"},
						"description": "所在区域（默认 domestic）",
					},
					"policy": map[string]any{
						"type":        "string",
						"enum":        []string{"blacklist", "whitelist"},
						"description": "分流策略（默认 blacklist）",
					},
					"exit_node_ids": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "加速设备 ID 列表（纯数字，如 [\"4997342800601732\"]）",
					},
					"confirm": map[string]any{"type": "boolean", "description": "二次确认开关，必须为 true 才会写入并生效"},
				},
				"required": []string{"enabled"},
			},
		},
		{
			Name:        "remote_deploy_node",
			Description: "通过本机 MCP 端到端在远端 Linux 主机或本机 OrbStack Ubuntu 虚拟机上完成：探测架构 → 从 ctl.mynet.club 下载并核验 SHA256 → 安装纯 Agent CLI → 创建节点并免登录认领（token 全程不外泄）→ 启动隧道与路由 → 可选一键开启旁路网关（含 nftables、防火墙持久化与出口透明分流）。破坏性操作：未传 confirm=true 仅返回预览，传 confirm=true 才执行。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"transport": map[string]any{
						"type":        "string",
						"enum":        []string{"ssh", "orb"},
						"description": "远端连接方式：ssh（标准 SSH）或 orb（本机 OrbStack 虚拟机）",
					},
					"target": map[string]any{
						"type":        "string",
						"description": "目标标识：ssh 时为 user@host（如 root@192.168.1.10），orb 时为虚拟机名（如 mynet-gw-test）",
					},
					"port": map[string]any{
						"type":        "integer",
						"description": "可选：SSH 端口（默认 22）",
					},
					"local_user": map[string]any{
						"type":        "string",
						"description": "可选：在本机执行 ssh/orb 的非特权用户名（默认读取 MYNET_MCP_USER / SUDO_USER / macOS 当前桌面用户，确保读取该用户的 ~/.ssh 私钥与 ~/.orbstack 配置而非 root）",
					},
					"channel": map[string]any{
						"type":        "string",
						"enum":        []string{"stable", "beta", "dev"},
						"description": "安装包渠道（省略时跟随本机升级渠道）",
					},
					"node_id": map[string]any{
						"type":        "string",
						"description": "可选：要认领的已有节点 ID（纯数字）；与 node_name 二选一",
					},
					"node_name": map[string]any{
						"type":        "string",
						"description": "可选：自动新建节点的名称（至少 3 字符）；未传 node_id 时必填",
					},
					"enable_gateway": map[string]any{
						"type":        "boolean",
						"description": "是否在安装认领后自动开启旁路网关模式（安装/启用 nftables、刷新 detector、防火墙持久化；若提供 exit_node_id 则同步开启透明分流）",
					},
					"exit_node_id": map[string]any{
						"type":        "string",
						"description": "可选：开启旁路网关透明 AI 加速时使用的加速设备 ID（纯数字）",
					},
					"region": map[string]any{
						"type":        "string",
						"enum":        []string{"domestic", "international"},
						"description": "可选：旁路网关分流区域（默认 domestic）",
					},
					"policy": map[string]any{
						"type":        "string",
						"enum":        []string{"blacklist", "whitelist"},
						"description": "可选：旁路网关分流策略（默认 blacklist）",
					},
					"confirm": map[string]any{
						"type":        "boolean",
						"description": "二次确认开关，必须为 true 才会实际连接目标机执行安装与配置",
					},
				},
				"required": []string{"transport", "target"},
			},
		},
	}
	return append(defs, mcpRemoteExtraToolDefinitions()...)
}

func (s *Server) executeMCPRemoteDeployTool(name string, args map[string]any) (any, bool, bool) {
	switch name {
	case "get_gateway_proxy":
		out, isErr := s.mcpGetGatewayProxy()
		return out, isErr, true
	case "set_gateway_proxy":
		out, isErr := s.mcpSetGatewayProxy(args)
		return out, isErr, true
	case "remote_deploy_node":
		out, isErr := s.mcpRemoteDeployNode(args)
		return out, isErr, true
	default:
		return s.executeMCPRemoteExtraTool(name, args)
	}
}

func (s *Server) mcpGetGatewayProxy() (any, bool) {
	data, err := s.callLocalJSON(http.MethodGet, "/api/v1/plugin/proxy", nil)
	if err != nil {
		return map[string]any{"error": err.Error()}, true
	}
	return data, false
}

func (s *Server) mcpSetGatewayProxy(args map[string]any) (any, bool) {
	enabled, ok := args["enabled"].(bool)
	if !ok {
		return map[string]any{"error": "enabled (boolean) 必填"}, true
	}
	role := strings.ToLower(strings.TrimSpace(anyToString(args["role"])))
	if role == "" {
		role = "client"
	}
	if role != "client" && role != "server" && role != "both" {
		return map[string]any{"error": "role 仅支持 client、server 或 both"}, true
	}
	region := strings.ToLower(strings.TrimSpace(anyToString(args["region"])))
	if region == "" {
		region = "domestic"
	}
	if region != "domestic" && region != "international" {
		return map[string]any{"error": "region 仅支持 domestic 或 international"}, true
	}
	policyMode := strings.ToLower(strings.TrimSpace(anyToString(args["policy"])))
	if policyMode == "" {
		policyMode = "blacklist"
	}
	if policyMode != "blacklist" && policyMode != "whitelist" {
		return map[string]any{"error": "policy 仅支持 blacklist 或 whitelist"}, true
	}

	var exits []map[string]any
	if rawList, ok := args["exit_node_ids"].([]any); ok {
		for _, item := range rawList {
			nid := strings.TrimSpace(anyToString(item))
			if nid == "" {
				continue
			}
			if !reSafeNodeID.MatchString(nid) {
				return map[string]any{"error": "exit_node_ids 包含非法节点 ID: " + nid}, true
			}
			exits = append(exits, map[string]any{
				"node_id": nid,
				"weight":  100,
				"enabled": true,
			})
		}
	}

	policyObj := map[string]any{
		"enabled": enabled,
		"role":    role,
		"region":  region,
		"policy":  policyMode,
	}
	if len(exits) > 0 {
		policyObj["exits"] = exits
	}

	confirm, _ := args["confirm"].(bool)
	if !confirm {
		return map[string]any{
			"dry_run": true,
			"message": "预览模式：请传入 confirm=true 以应用该旁路网关代理策略",
			"policy":  policyObj,
		}, false
	}

	data, err := s.callLocalJSON(http.MethodPost, "/api/v1/plugin/proxy", map[string]any{
		"policy": policyObj,
	})
	if err != nil {
		return map[string]any{"error": err.Error()}, true
	}
	return data, false
}

func (s *Server) mcpRemoteDeployNode(args map[string]any) (any, bool) {
	transport := strings.ToLower(strings.TrimSpace(anyToString(args["transport"])))
	target := strings.TrimSpace(anyToString(args["target"]))
	nodeID := strings.TrimSpace(anyToString(args["node_id"]))
	nodeName := strings.TrimSpace(anyToString(args["node_name"]))
	channel, err := s.remoteInstallChannel(args["channel"])
	if err != nil {
		return map[string]any{"error": err.Error()}, true
	}
	hasChannel := strings.TrimSpace(anyToString(args["channel"])) != ""
	_, hasEnableGW := args["enable_gateway"]

	// 信息不足时返回结构化交互式选项（优先选择项，文本项带安全校验提示），不直接报错或盲猜。
	if transport == "" || target == "" || (nodeID == "" && nodeName == "") {
		var existingNodes []remoteDeployOption
		if nodeID == "" && nodeName == "" {
			existingNodes = s.listExistingNodeOptions()
		}
		qs := buildMissingRemoteDeployQuestions(transport, target, nodeID, nodeName, channel, hasChannel, hasEnableGW, existingNodes)
		return map[string]any{
			"needs_input": true,
			"message":     "远程安装参数不完整，请按下方选项补充信息（严禁提供 SSH 密码或私钥）。",
			"questions":   qs,
		}, false
	}

	if transport != "ssh" && transport != "orb" {
		return map[string]any{"error": "transport 仅支持 ssh 或 orb"}, true
	}
	if !reSafeRemoteTarget.MatchString(target) {
		return map[string]any{"error": "target 格式非法（仅允许字母、数字及 ._@:-，严禁空格或命令注入字符）"}, true
	}
	if transport == "ssh" && validateSSHTarget(target) != nil {
		var existingNodes []remoteDeployOption
		if nodeID == "" && nodeName == "" {
			existingNodes = s.listExistingNodeOptions()
		}
		qs := buildMissingRemoteDeployQuestions(transport, "", nodeID, nodeName, channel, hasChannel, hasEnableGW, existingNodes)
		return map[string]any{
			"needs_input": true,
			"message":     "SSH 连接必须明确登录账号与 IP/主机名（例如 arthur@192.168.0.16），请先补充完整后再探测登录。",
			"questions":   qs,
		}, false
	}
	port := 22
	if rawPort, ok := args["port"]; ok {
		switch v := rawPort.(type) {
		case float64:
			port = int(v)
		case int:
			port = v
		}
	}
	if port < 1 || port > 65535 {
		return map[string]any{"error": "port 必须在 1..65535 之间"}, true
	}
	localUser, err := resolveLocalExecUser(anyToString(args["local_user"]))
	if err != nil {
		return map[string]any{"error": err.Error()}, true
	}

	if nodeID != "" && !reSafeNodeID.MatchString(nodeID) {
		return map[string]any{"error": "node_id 必须为纯数字"}, true
	}
	if nodeID == "" {
		if nerr := validateNodeName(nodeName); nerr != nil {
			return map[string]any{"error": nerr.Error()}, true
		}
	}

	enableGateway, _ := args["enable_gateway"].(bool)
	exitNodeID := strings.TrimSpace(anyToString(args["exit_node_id"]))
	if exitNodeID != "" && !reSafeNodeID.MatchString(exitNodeID) {
		return map[string]any{"error": "exit_node_id 必须为纯数字"}, true
	}
	region := strings.ToLower(strings.TrimSpace(anyToString(args["region"])))
	if region == "" {
		region = "domestic"
	}
	if region != "domestic" && region != "international" {
		return map[string]any{"error": "region 仅支持 domestic 或 international"}, true
	}
	policyMode := strings.ToLower(strings.TrimSpace(anyToString(args["policy"])))
	if policyMode == "" {
		policyMode = "blacklist"
	}
	if policyMode != "blacklist" && policyMode != "whitelist" {
		return map[string]any{"error": "policy 仅支持 blacklist 或 whitelist"}, true
	}

	gw := firstGateway()
	if gw == "" {
		gw = "https://gw.mynet.club"
	}
	fallbackGW := "https://gwmn.dsplat.com"
	gwList := gw
	if !strings.Contains(gwList, "gwmn.dsplat.com") {
		gwList = gw + "," + fallbackGW
	}

	execFn := runRemoteShell
	if mcpRemoteExecOverride != nil {
		execFn = mcpRemoteExecOverride
	}

	confirm, _ := args["confirm"].(bool)
	if !confirm {
		// 开始动手前先做只读机器检查，把真实检查结果放进确认预览，避免盲装。
		resp := map[string]any{
			"dry_run":        true,
			"transport":      transport,
			"target":         target,
			"local_user":     localUser,
			"channel":        channel,
			"gateway":        gwList,
			"node_id":        nodeID,
			"node_name":      nodeName,
			"enable_gateway": enableGateway,
			"exit_node_id":   exitNodeID,
			"region":         region,
			"policy":         policyMode,
		}
		if pf, perr := s.probeLinuxPreflight(execFn, transport, target, port, localUser); perr != nil {
			resp["preflight_ok"] = false
			resp["preflight_warning"] = "只读探测未完成: " + perr.Error()
			resp["message"] = "只读机器检查未通过，请先按下方快捷命令在终端配置 SSH 密钥免密登录，配置完成后再重试（当前不可确认执行）。"
			if transport == "ssh" {
				resp["ssh_setup_guide"] = buildSSHKeySetupGuide(target, port, false, perr)
			}
		} else {
			resp["preflight_ok"] = true
			resp["preflight"] = pf
			resp["message"] = "只读检查已完成，请核对目标机现状后点击「确认执行」以开始远程安装与配置。"
		}
		return resp, false
	}

	steps := make([]map[string]any, 0, 7)

	// 1. 探测目标机系统、架构与网关连通性（若 gw.mynet.club 不可达而 gwmn.dsplat.com 可达，自动优先使用国内反代网关）
	probeCtx, cancelProbe := context.WithTimeout(context.Background(), remoteDeployProbeTimeout)
	probeOut, err := execFn(probeCtx, transport, target, port, localUser, "", `uname -s && uname -m && (command -v systemctl >/dev/null 2>&1 && echo systemd || echo non-systemd) && (curl -sS --connect-timeout 3 --max-time 5 -o /dev/null -w '%{http_code}' https://gw.mynet.club/ 2>/dev/null | grep -qv '^000$' && echo gw_ok || echo gw_fail) && (curl -sS --connect-timeout 3 --max-time 5 -o /dev/null -w '%{http_code}' https://gwmn.dsplat.com/ 2>/dev/null | grep -qv '^000$' && echo gwmn_ok || echo gwmn_fail)`)
	cancelProbe()
	if err != nil {
		return map[string]any{"error": "远端前置探测失败: " + err.Error(), "output": truncateOutput(probeOut, 1024)}, true
	}
	probeLines := nonEmptyLines(probeOut)
	if len(probeLines) < 2 {
		return map[string]any{"error": "无法解析远端系统与架构", "output": truncateOutput(probeOut, 512)}, true
	}
	remoteOS := strings.ToLower(probeLines[0])
	if remoteOS != "linux" {
		return map[string]any{"error": "当前仅支持 Linux 目标机，探测到: " + probeLines[0]}, true
	}
	arch := normalizeRemoteArch(probeLines[1])
	if len(probeLines) >= 5 && probeLines[3] == "gw_fail" && probeLines[4] == "gwmn_ok" {
		gwList = fallbackGW + "," + gw
	}
	steps = append(steps, map[string]any{"step": "preflight", "os": remoteOS, "arch": arch, "gateways": gwList})

	// 2. 向 ctl.mynet.club 解析目标包与 SHA256
	ctlBase := resolveMCPCTLBaseURL()
	artifacts, warnings := fetchRemoteArtifacts(context.Background(), ctlBase, []string{"mynet-cli"}, "linux", arch, channel, "")
	var agentArt *remoteInstallArtifact
	for i := range artifacts {
		if artifacts[i].Product == "mynet-cli" {
			agentArt = &artifacts[i]
			break
		}
	}
	if agentArt == nil {
		return map[string]any{
			"error":    fmt.Sprintf("未在 %s (%s 渠道) 找到 linux/%s 的 mynet-cli 产物", ctlBase, channel, arch),
			"warnings": warnings,
		}, true
	}
	if !reSafeHex64.MatchString(agentArt.SHA256) {
		return map[string]any{"error": "远端产物缺少合法 SHA256 校验值，拒绝安装"}, true
	}
	steps = append(steps, map[string]any{
		"step":    "resolve_artifact",
		"version": agentArt.Version,
		"file":    agentArt.File,
		"url":     agentArt.URL,
		"signed":  agentArt.Signed,
	})

	// 3. 本机下载并校验 SHA256（可走本机加速），再通过 SSH/Orb 管道直推到目标机（无需目标机直连外网/Cloudflare）
	dlCtx, cancelDL := context.WithTimeout(context.Background(), remoteDeployDownloadTimeout)
	pkgBytes, err := downloadAndVerifyArtifact(dlCtx, *agentArt)
	cancelDL()
	if err != nil {
		return map[string]any{
			"error": "本机下载或校验安装包失败: " + err.Error(),
			"steps": steps,
		}, true
	}

	pushFn := pushRemoteFile
	if mcpRemotePushOverride != nil {
		pushFn = mcpRemotePushOverride
	}
	remotePkgPath := path.Join("/tmp/mynet-mcp-install", path.Base(agentArt.File))
	pushCtx, cancelPush := context.WithTimeout(context.Background(), remoteDeployCmdTimeout)
	pushOut, err := pushFn(pushCtx, transport, target, port, localUser, pkgBytes, remotePkgPath)
	cancelPush()
	if err != nil {
		return map[string]any{
			"error":  "推送安装包到目标机失败: " + err.Error(),
			"steps":  steps,
			"output": truncateOutput(pushOut, 2048),
		}, true
	}
	steps = append(steps, map[string]any{
		"step":            "download_and_push",
		"size_bytes":      len(pkgBytes),
		"sha256_verified": true,
		"remote_path":     remotePkgPath,
	})

	// 4. 在目标机复核 SHA256、解压并执行 install.sh（零外网下载）
	installScript := buildRemoteLinuxInstallScript(path.Base(agentArt.File), agentArt.SHA256, gwList)
	instCtx, cancelInst := context.WithTimeout(context.Background(), remoteDeployCmdTimeout)
	instOut, err := execFn(instCtx, transport, target, port, localUser, "", installScript)
	cancelInst()
	if err != nil {
		return map[string]any{
			"error":  "远端解压或安装失败: " + err.Error(),
			"steps":  steps,
			"output": truncateOutput(instOut, 2048),
		}, true
	}
	steps = append(steps, map[string]any{"step": "install", "ok": true})

	// 4. 创建节点（如未传 node_id）并签发一次性 claim_token（token 绝不外泄）
	overlayIP := ""
	if nodeID == "" {
		created, isErr := s.mcpNodeCreate(map[string]any{
			"node_name":   nodeName,
			"vpn_type":    "gnb",
			"description": "deployed via MCP remote_deploy_node",
		})
		if isErr {
			return map[string]any{"error": "MCP 创建节点失败", "detail": created, "steps": steps}, true
		}
		if m, ok := created.(map[string]any); ok {
			nodeID = strings.TrimSpace(anyToString(m["node_id"]))
			overlayIP = strings.TrimSpace(anyToString(m["overlay_ip"]))
		}
		if nodeID == "" {
			return map[string]any{"error": "MCP 创建节点未返回 node_id", "steps": steps}, true
		}
		steps = append(steps, map[string]any{"step": "node_create", "node_id": nodeID, "node_name": nodeName, "overlay_ip": overlayIP})
	}

	issued, isErr := s.mcpNodeIssueClaimToken(map[string]any{"node_id": nodeID})
	if isErr {
		return map[string]any{"error": "MCP 签发认领 token 失败", "detail": issued, "steps": steps}, true
	}
	claimToken := ""
	if m, ok := issued.(map[string]any); ok {
		claimToken = strings.TrimSpace(anyToString(m["claim_token"]))
		if claimToken == "" {
			claimToken = strings.TrimSpace(anyToString(m["token"]))
		}
	}
	if !reSafeHex64.MatchString(claimToken) {
		return map[string]any{"error": "MCP 签发认领 token 格式异常", "steps": steps}, true
	}

	// 5. 通过 stdin 将一次性 token 安全传入目标机执行免登录认领、归位 unit、重启 mynetd 与隧道并应用路由
	claimScript := `set -eu
IFS= read -r CLAIM_TOK
test -n "$CLAIM_TOK"
MYNET_HOME=/opt/mynet /opt/mynet/bin/mynet node claim --token "$CLAIM_TOK"
unset CLAIM_TOK
systemctl reset-failed mynet_gnb >/dev/null 2>&1 || true
if grep -q '/conf/local/default' /etc/systemd/system/mynet_gnb.service 2>/dev/null; then
  MYNET_HOME=/opt/mynet /opt/mynet/bin/mynet install --prefix /opt/mynet --home /opt/mynet --gnb-bin /opt/mynet/bin/gnb || true
fi
systemctl daemon-reload
systemctl restart mynetd
sleep 2
systemctl reset-failed mynet_gnb >/dev/null 2>&1 || true
systemctl restart mynet_gnb
sleep 2
MYNET_HOME=/opt/mynet /opt/mynet/bin/mynet apply --active --auto || true
`
	claimCtx, cancelClaim := context.WithTimeout(context.Background(), remoteDeployCmdTimeout)
	claimOut, err := execFn(claimCtx, transport, target, port, localUser, claimToken+"\n", claimScript)
	cancelClaim()
	if err != nil {
		return map[string]any{
			"error":  "远端节点认领或启动隧道失败: " + err.Error(),
			"steps":  steps,
			"output": sanitizeTokenFromOutput(truncateOutput(claimOut, 2048), claimToken),
		}, true
	}
	steps = append(steps, map[string]any{"step": "claim_and_start_tunnel", "node_id": nodeID, "ok": true})

	// 6. 可选：开启旁路网关模式（安装 nftables、刷新 detector、防火墙持久化、并通过目标机本地 MCP 开启透明分流）
	if enableGateway {
		gwScript := buildRemoteGatewaySetupScript(exitNodeID, region, policyMode)
		gwCtx, cancelGW := context.WithTimeout(context.Background(), remoteDeployCmdTimeout)
		gwOut, err := execFn(gwCtx, transport, target, port, localUser, "", gwScript)
		cancelGW()
		if err != nil {
			return map[string]any{
				"error":  "远端旁路网关装配失败: " + err.Error(),
				"steps":  steps,
				"output": truncateOutput(gwOut, 2048),
			}, true
		}
		steps = append(steps, map[string]any{
			"step":         "enable_gateway",
			"ok":           true,
			"exit_node_id": exitNodeID,
			"region":       region,
			"policy":       policyMode,
		})
	}

	// 7. 终态验收快照
	verifyScript := `set -eu
echo "VERSION=$(MYNET_HOME=/opt/mynet /opt/mynet/bin/mynet version | head -n 1)"
echo "FORM=$(MYNET_HOME=/opt/mynet /opt/mynet/bin/mynet config form 2>/dev/null || echo unknown)"
echo "MYNETD=$(systemctl is-active mynetd 2>/dev/null || echo unknown)"
echo "MYNET_GNB=$(systemctl is-active mynet_gnb 2>/dev/null || echo unknown)"
echo "IP_FORWARD=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo 0)"
echo "TUN_IP=$(ip -4 -o addr show dev gnb_tun 2>/dev/null | awk '{print $4}' | head -n 1)"
echo "NFT_TABLES=$(nft list tables 2>/dev/null | tr '\n' ',' | sed 's/,$//')"
echo "TABLE_200=$(ip route show table 200 2>/dev/null | head -n 1)"
echo "FW_RULE=$(ip rule show 2>/dev/null | grep '0xc8' | head -n 1)"
`
	verCtx, cancelVer := context.WithTimeout(context.Background(), remoteDeployProbeTimeout)
	verOut, _ := execFn(verCtx, transport, target, port, localUser, "", verifyScript)
	cancelVer()
	verifyMap := parseKeyValueLines(verOut)
	steps = append(steps, map[string]any{"step": "verify", "status": verifyMap})

	return map[string]any{
		"success":        true,
		"transport":      transport,
		"target":         target,
		"arch":           arch,
		"channel":        channel,
		"version":        agentArt.Version,
		"node_id":        nodeID,
		"node_name":      nodeName,
		"overlay_ip":     overlayIP,
		"enable_gateway": enableGateway,
		"exit_node_id":   exitNodeID,
		"verify":         verifyMap,
		"steps":          steps,
	}, false
}

func downloadAndVerifyArtifact(ctx context.Context, art remoteInstallArtifact) ([]byte, error) {
	if strings.TrimSpace(art.URL) == "" {
		return nil, fmt.Errorf("产物下载地址为空")
	}
	wantSHA := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(art.SHA256)), "sha256:")
	if !reSafeHex64.MatchString(wantSHA) {
		return nil, fmt.Errorf("产物缺少合法 SHA256 校验值")
	}
	hc := mcpCTLHTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: remoteDeployDownloadTimeout}
	}
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, art.URL, nil)
		if err != nil {
			return nil, err
		}
		resp, err := hc.Do(req)
		if err != nil {
			lastErr = err
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(1 * time.Second):
				continue
			}
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, remoteDeployMaxArtifactSize+1))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("下载返回 HTTP %d", resp.StatusCode)
			continue
		}
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if len(data) > remoteDeployMaxArtifactSize {
			return nil, fmt.Errorf("产物超过最大允许体积 (%d bytes)", remoteDeployMaxArtifactSize)
		}
		sum := sha256.Sum256(data)
		gotSHA := hex.EncodeToString(sum[:])
		if gotSHA != wantSHA {
			return nil, fmt.Errorf("本机 SHA256 校验失败: 期望 %s，实际 %s", wantSHA, gotSHA)
		}
		return data, nil
	}
	return nil, lastErr
}

func pushRemoteFile(ctx context.Context, transport, target string, port int, localUser string, data []byte, remotePath string) (string, error) {
	remoteDir := path.Dir(remotePath)
	writeScript := fmt.Sprintf("mkdir -p %s && cat > %s", shellSingleQuote(remoteDir), shellSingleQuote(remotePath))
	var cmd *exec.Cmd
	switch transport {
	case "orb":
		cmd = exec.CommandContext(ctx, "orb", "-m", target, "-u", "root", "sh", "-c", writeScript)
	case "ssh":
		quoted := shellSingleQuote(writeScript)
		wrapped := `if [ "$(id -u)" -eq 0 ]; then exec sh -c ` + quoted + `; else exec sudo -n sh -c ` + quoted + `; fi`
		args := []string{
			"-o", "BatchMode=yes",
			"-o", "ConnectTimeout=15",
			"-p", strconv.Itoa(port),
			target,
			wrapped,
		}
		cmd = exec.CommandContext(ctx, "ssh", args...)
	default:
		return "", fmt.Errorf("unsupported transport for file push: %s", transport)
	}
	if _, err := applyLocalExecUser(cmd, localUser); err != nil {
		return "", fmt.Errorf("切换本机执行账户失败: %w", err)
	}
	cmd.Stdin = bytes.NewReader(data)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

func buildRemoteLinuxInstallScript(file, sha256Hex, gw string) string {
	return fmt.Sprintf(`set -eu
mkdir -p /tmp/mynet-mcp-install
cd /tmp/mynet-mcp-install
rm -rf pkg && mkdir -p pkg
echo "%s  %s" | sha256sum -c -
tar -xzf %s -C pkg
INST=$(find pkg -maxdepth 3 -name install.sh -type f | head -n 1)
INST_RC=0
if [ -n "$INST" ]; then
  sh "$INST" --prefix /opt/mynet --home /opt/mynet --gateways %s || INST_RC=$?
else
  mkdir -p /opt/mynet/bin /opt/mynet/conf /opt/mynet/var
  for b in mynet mynetd gnb gnb_ctl gnb_crypto gnb_es; do
    F=$(find pkg -maxdepth 3 -name "$b" -type f | head -n 1)
    [ -n "$F" ] && install -m 0755 "$F" "/opt/mynet/bin/$b"
  done
  ln -sf /opt/mynet/bin/mynet /usr/local/bin/mynet
  /opt/mynet/bin/mynet install --prefix /opt/mynet --home /opt/mynet --gateways %s --gnb-bin /opt/mynet/bin/gnb || INST_RC=$?
fi
# 干净机器在认领节点前尚无 node.conf，mynet_gnb.service 首次 enable --now 会返回 1；只要二进制与 mynetd 均已就绪即可进入下一步认领。
if [ "$INST_RC" -ne 0 ]; then
  test -x /opt/mynet/bin/mynet
  test -x /opt/mynet/bin/mynetd
  if command -v systemctl >/dev/null 2>&1; then
    systemctl is-active --quiet mynetd || systemctl start mynetd
  fi
fi
`, sha256Hex, file, shellSingleQuote(file), shellSingleQuote(gw), shellSingleQuote(gw))
}

func buildRemoteGatewaySetupScript(exitNodeID, region, policyMode string) string {
	var b strings.Builder
	b.WriteString(`set -eu
if ! command -v nft >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables dnsmasq-base
  fi
fi
if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files nftables.service >/dev/null 2>&1; then
  systemctl enable --now nftables || true
fi
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
MYNET_HOME=/opt/mynet /opt/mynet/bin/mynet config form gw >/dev/null 2>&1 || true
MYNET_HOME=/opt/mynet /opt/mynet/bin/mynet detector --force
MYNET_HOME=/opt/mynet /opt/mynet/bin/mynet firewall sync
`)
	if exitNodeID != "" {
		rpcPayload := map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "set_gateway_proxy",
				"arguments": map[string]any{
					"enabled":       true,
					"role":          "client",
					"region":        region,
					"policy":        policyMode,
					"exit_node_ids": []string{exitNodeID},
					"confirm":       true,
				},
			},
		}
		rawRPC, _ := json.Marshal(rpcPayload)
		b.WriteString("RESP=$(curl -fsS -X POST http://127.0.0.1:8096/mcp -H 'Content-Type: application/json' -d ")
		b.WriteString(shellSingleQuote(string(rawRPC)))
		b.WriteString(")\n")
		b.WriteString(`echo "$RESP" | grep -q '"isError":false' || { echo "remote set_gateway_proxy failed: $RESP" >&2; exit 1; }`)
		b.WriteString("\n")
	}
	return b.String()
}

func runRemoteShell(ctx context.Context, transport, target string, port int, localUser string, stdin string, script string) (string, error) {
	return runRemoteShellOutput(ctx, transport, target, port, localUser, stdin, script, true)
}

// Structured protocol replies must not include diagnostic output from SSH.
func runRemoteShellOutput(ctx context.Context, transport, target string, port int, localUser string, stdin string, script string, includeStderr bool) (string, error) {
	var cmd *exec.Cmd
	switch transport {
	case "orb":
		cmd = exec.CommandContext(ctx, "orb", "-m", target, "-u", "root", "bash", "-c", script)
	case "ssh":
		quotedScript := shellSingleQuote(script)
		wrapped := `if [ "$(id -u)" -eq 0 ]; then exec sh -c ` + quotedScript + `; else exec sudo -n sh -c ` + quotedScript + `; fi`
		args := []string{
			"-o", "BatchMode=yes",
			"-o", "ConnectTimeout=15",
			"-p", strconv.Itoa(port),
			target,
			wrapped,
		}
		cmd = exec.CommandContext(ctx, "ssh", args...)
	case "ssh-win":
		// Windows OpenSSH 直接调用 PowerShell -EncodedCommand，不经 Linux sh/sudo 包装，且免疫引号注入。
		encoded := encodePowerShellUTF16LE(script)
		args := []string{
			"-o", "BatchMode=yes",
			"-o", "ConnectTimeout=15",
			"-p", strconv.Itoa(port),
			target,
			"powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded,
		}
		cmd = exec.CommandContext(ctx, "ssh", args...)
	default:
		return "", fmt.Errorf("unsupported transport: %s", transport)
	}
	if _, err := applyLocalExecUser(cmd, localUser); err != nil {
		return "", fmt.Errorf("切换本机执行账户失败: %w", err)
	}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	if includeStderr {
		cmd.Stderr = &out
	}
	err := cmd.Run()
	return out.String(), err
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func encodePowerShellUTF16LE(script string) string {
	u16 := utf16.Encode([]rune(script))
	buf := make([]byte, len(u16)*2)
	for i, v := range u16 {
		buf[2*i] = byte(v)
		buf[2*i+1] = byte(v >> 8)
	}
	return base64.StdEncoding.EncodeToString(buf)
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		t := strings.TrimSpace(line)
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

func parseKeyValueLines(s string) map[string]string {
	res := map[string]string{}
	for _, line := range nonEmptyLines(s) {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		res[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	return res
}

func truncateOutput(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[len(s)-max:]
}

func sanitizeTokenFromOutput(s, tok string) string {
	if tok == "" {
		return s
	}
	return strings.ReplaceAll(s, tok, "<REDACTED_TOKEN>")
}
