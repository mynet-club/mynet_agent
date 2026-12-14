package localapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	remoteDeployCmdTimeout   = 180 * time.Second
	remoteDeployProbeTimeout = 20 * time.Second
)

// remoteExecFunc 执行远端命令的钩子，单测可注入替身而不调用真实 ssh/orb。
type remoteExecFunc func(ctx context.Context, transport, target string, port int, stdin string, script string) (string, error)

var mcpRemoteExecOverride remoteExecFunc

var (
	reSafeRemoteTarget = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@:-]{0,127}$`)
	reSafeNodeID       = regexp.MustCompile(`^[0-9]{1,32}$`)
	reSafeHex64        = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

func mcpRemoteDeployToolDefinitions() []mcpToolDef {
	return []mcpToolDef{
		{
			Name:        "get_gateway_proxy",
			Description: "读取本机旁路网关代理分流策略（role / region / policy / exits / dirty 状态，只读）。",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "set_gateway_proxy",
			Description: "配置并应用本机旁路网关代理分流策略（双控写意图 → 自动回写云端 → 自动执行 mynet proxy apply）。破坏性操作：需传 confirm=true。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"enabled": map[string]any{"type": "boolean", "description": "是否启用旁路网关透明代理分流"},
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
						"description": "出口节点 ID 列表（纯数字，如 [\"4997342800601732\"]）",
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
					"channel": map[string]any{
						"type":        "string",
						"enum":        []string{"stable", "beta", "dev"},
						"description": "安装包渠道（默认 stable）",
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
						"description": "可选：开启旁路网关透明分流时使用的出口节点 ID（纯数字）",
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
		return nil, false, false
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
	if transport != "ssh" && transport != "orb" {
		return map[string]any{"error": "transport 仅支持 ssh 或 orb"}, true
	}
	target := strings.TrimSpace(anyToString(args["target"]))
	if !reSafeRemoteTarget.MatchString(target) {
		return map[string]any{"error": "target 格式非法（仅允许字母、数字及 ._@:-）"}, true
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
	channel := strings.ToLower(strings.TrimSpace(anyToString(args["channel"])))
	if channel == "" {
		channel = "stable"
	}
	if channel != "stable" && channel != "beta" && channel != "dev" {
		return map[string]any{"error": "channel 仅支持 stable、beta 或 dev"}, true
	}

	nodeID := strings.TrimSpace(anyToString(args["node_id"]))
	nodeName := strings.TrimSpace(anyToString(args["node_name"]))
	if nodeID == "" && nodeName == "" {
		return map[string]any{"error": "node_id 与 node_name 至少填写一项"}, true
	}
	if nodeID != "" && !reSafeNodeID.MatchString(nodeID) {
		return map[string]any{"error": "node_id 必须为纯数字"}, true
	}
	if nodeID == "" && len([]rune(nodeName)) < 3 {
		return map[string]any{"error": "node_name 至少 3 个字符"}, true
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
		gw = "wss://gw.mynet.club/v1/node/connect"
	}

	confirm, _ := args["confirm"].(bool)
	if !confirm {
		return map[string]any{
			"dry_run":        true,
			"message":        "预览模式：请传入 confirm=true 以通过 MCP 在目标机执行下载、安装、免登录认领与旁路网关配置",
			"transport":      transport,
			"target":         target,
			"channel":        channel,
			"gateway":        gw,
			"node_id":        nodeID,
			"node_name":      nodeName,
			"enable_gateway": enableGateway,
			"exit_node_id":   exitNodeID,
			"region":         region,
			"policy":         policyMode,
		}, false
	}

	execFn := runRemoteShell
	if mcpRemoteExecOverride != nil {
		execFn = mcpRemoteExecOverride
	}

	steps := make([]map[string]any, 0, 7)

	// 1. 探测目标机系统与架构
	probeCtx, cancelProbe := context.WithTimeout(context.Background(), remoteDeployProbeTimeout)
	probeOut, err := execFn(probeCtx, transport, target, port, "", "uname -s && uname -m && command -v systemctl >/dev/null 2>&1 && echo systemd || echo non-systemd")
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
	steps = append(steps, map[string]any{"step": "preflight", "os": remoteOS, "arch": arch})

	// 2. 向 ctl.mynet.club 解析目标包与 SHA256
	ctlBase := resolveMCPCTLBaseURL()
	artifacts, warnings := fetchRemoteArtifacts(context.Background(), ctlBase, []string{"mynet_agent"}, "linux", arch, channel)
	var agentArt *remoteInstallArtifact
	for i := range artifacts {
		if artifacts[i].Product == "mynet_agent" {
			agentArt = &artifacts[i]
			break
		}
	}
	if agentArt == nil {
		return map[string]any{
			"error":    fmt.Sprintf("未在 %s (%s 渠道) 找到 linux/%s 的 mynet_agent 产物", ctlBase, channel, arch),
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

	// 3. 在目标机下载、核验 SHA256、解压并执行 install.sh
	installScript := buildRemoteLinuxInstallScript(agentArt.URL, agentArt.File, agentArt.SHA256, gw)
	instCtx, cancelInst := context.WithTimeout(context.Background(), remoteDeployCmdTimeout)
	instOut, err := execFn(instCtx, transport, target, port, "", installScript)
	cancelInst()
	if err != nil {
		return map[string]any{
			"error":  "远端下载或安装失败: " + err.Error(),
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

	// 5. 通过 stdin 将一次性 token 安全传入目标机执行免登录认领、重启 mynetd、启动隧道与应用路由
	claimScript := `set -euo pipefail
IFS= read -r CLAIM_TOK
test -n "$CLAIM_TOK"
MYNET_HOME=/opt/mynet /opt/mynet/bin/mynet node claim --token "$CLAIM_TOK"
unset CLAIM_TOK
systemctl restart mynetd
sleep 2
systemctl restart mynet_gnb
sleep 2
MYNET_HOME=/opt/mynet /opt/mynet/bin/mynet apply --active --auto || true
`
	claimCtx, cancelClaim := context.WithTimeout(context.Background(), remoteDeployCmdTimeout)
	claimOut, err := execFn(claimCtx, transport, target, port, claimToken+"\n", claimScript)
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
		gwOut, err := execFn(gwCtx, transport, target, port, "", gwScript)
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
	verOut, _ := execFn(verCtx, transport, target, port, "", verifyScript)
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

func buildRemoteLinuxInstallScript(url, file, sha256Hex, gw string) string {
	return fmt.Sprintf(`set -euo pipefail
mkdir -p /tmp/mynet-mcp-install
cd /tmp/mynet-mcp-install
rm -rf pkg && mkdir -p pkg
curl -fsSL %s -o %s
echo "%s  %s" | sha256sum -c -
tar -xzf %s -C pkg
INST=$(find pkg -maxdepth 3 -name install.sh -type f | head -n 1)
if [ -n "$INST" ]; then
  sh "$INST" --prefix /opt/mynet --home /opt/mynet --gateways %s
else
  mkdir -p /opt/mynet/bin /opt/mynet/conf /opt/mynet/var
  for b in mynet mynetd gnb gnb_ctl gnb_crypto gnb_es; do
    F=$(find pkg -maxdepth 3 -name "$b" -type f | head -n 1)
    [ -n "$F" ] && install -m 0755 "$F" "/opt/mynet/bin/$b"
  done
  ln -sf /opt/mynet/bin/mynet /usr/local/bin/mynet
  /opt/mynet/bin/mynet install --prefix /opt/mynet --home /opt/mynet --gateways %s --gnb-bin /opt/mynet/bin/gnb
fi
`, shellSingleQuote(url), shellSingleQuote(file), sha256Hex, file, shellSingleQuote(file), shellSingleQuote(gw), shellSingleQuote(gw))
}

func buildRemoteGatewaySetupScript(exitNodeID, region, policyMode string) string {
	var b strings.Builder
	b.WriteString(`set -euo pipefail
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

func runRemoteShell(ctx context.Context, transport, target string, port int, stdin string, script string) (string, error) {
	var cmd *exec.Cmd
	switch transport {
	case "orb":
		cmd = exec.CommandContext(ctx, "orb", "-m", target, "-u", "root", "bash", "-c", script)
	case "ssh":
		args := []string{
			"-o", "BatchMode=yes",
			"-o", "ConnectTimeout=15",
			"-p", strconv.Itoa(port),
			target,
			"bash", "-c", shellSingleQuote(script),
		}
		cmd = exec.CommandContext(ctx, "ssh", args...)
	default:
		return "", fmt.Errorf("unsupported transport: %s", transport)
	}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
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
