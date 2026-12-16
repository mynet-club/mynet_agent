package localapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/shared/tipskb"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

const (
	defaultDiagTimeoutSec   = 15
	maxDiagTimeoutSec       = 45
	defaultTuningTimeoutSec = 25
	maxTuningTimeoutSec     = 60
	kbContribSubdir         = "kb_contributions"
)

// localDiagExecOverride 允许单元测试注入本机只读/调优命令执行替身。
var localDiagExecOverride func(ctx context.Context, script string) (string, error)

var (
	ifaceNamePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)
	kbSlugSanitizeRe   = regexp.MustCompile(`[^a-z0-9-]+`)
	kbMultiDashRe      = regexp.MustCompile(`-+`)
	ipv4AnonRe         = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)
	sshTargetAnonRe    = regexp.MustCompile(`\b[A-Za-z0-9._-]{1,32}@(?:[A-Za-z0-9.-]+\.[A-Za-z]{2,}|(?:\d{1,3}\.){3}\d{1,3})\b`)
	bearerTokenAnonRe  = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{6,}`)
	kvSecretAnonRe     = regexp.MustCompile(`(?i)\b(token|password|passwd|secret|api[_-]?key|passcode)\s*[:=]\s*\S+`)
	validTuningActions = map[string]tuningActionMeta{
		"enable_bbr": {
			Title:       "启用 TCP BBR 拥塞控制与 fq 队列",
			KBRef:       "tcp-tunnel-experience.md §3（BBR + TCP_NODELAY 应对跨网丢包）",
			BackupPlan:  "备份现有 /etc/sysctl.d/99-mynet-bbr.conf 与 /etc/modules-load.d/mynet-bbr.conf",
			RollbackCmd: "sysctl -w net.ipv4.tcp_congestion_control=cubic && rm -f /etc/sysctl.d/99-mynet-bbr.conf",
		},
		"enable_pmtu_probing": {
			Title:       "开启内核 TCP PMTU 黑洞探测（tcp_mtu_probing=1）",
			KBRef:       "tcp-tunnel-experience.md §2（PMTU 黑洞 + MSS clamp）",
			BackupPlan:  "备份现有 /etc/sysctl.d/99-mynet-pmtu.conf",
			RollbackCmd: "sysctl -w net.ipv4.tcp_mtu_probing=0 && rm -f /etc/sysctl.d/99-mynet-pmtu.conf",
		},
		"disable_gro": {
			Title:       "关闭转发网卡 GRO 卸载（防 TUN 跨边界 TCP 校验和损坏）",
			KBRef:       "tcp-tunnel-experience.md §1（GRO → GSO 大包进 TUN 校验和损坏）",
			NeedsIface:  true,
			BackupPlan:  "备份 /etc/rc.local（如存在）并记录当前 ethtool -k 状态",
			RollbackCmd: "ethtool -K <iface> gro on",
		},
		"enable_mss_clamp": {
			Title:       "为隧道转发启用双向 TCP MSS Clamp（OpenWrt mtu_fix / Linux TCPMSS）",
			KBRef:       "tcp-tunnel-experience.md §2（PMTU 黑洞 + 网关缺 MSS clamp）",
			BackupPlan:  "OpenWrt 备份 /etc/config/firewall；Linux 记录现有 mangle FORWARD 规则",
			RollbackCmd: "OpenWrt 从备份恢复 /etc/config/firewall 并 reload；Linux 删除对应 TCPMSS 规则",
		},
		"enable_ip_forward": {
			Title:       "开启内核 IPv4 转发（net.ipv4.ip_forward=1）",
			KBRef:       "troubleshoot-connectivity.md §5（防火墙放行 + 回程转发）",
			BackupPlan:  "备份现有 /etc/sysctl.d/99-mynet-forward.conf",
			RollbackCmd: "sysctl -w net.ipv4.ip_forward=0 && rm -f /etc/sysctl.d/99-mynet-forward.conf",
		},
		"apply_routes": {
			Title:       "应用 MyNet 路由与驱动配置（mynet apply --active --auto）",
			KBRef:       "troubleshoot-connectivity.md §4（步骤 D 系统路由可达）",
			BackupPlan:  "由 mynet apply 幂等装配 OS 路由",
			RollbackCmd: "mynet config sync",
		},
		"restart_gnb": {
			Title:       "按服务规范重启 GNB 隧道（不按进程名强杀）",
			KBRef:       "node-connectivity-checklist.md §5（进程生命周期铁律）",
			BackupPlan:  "无配置文件改写，仅平滑重启服务",
			RollbackCmd: "mynet service status gnb",
		},
		"restart_mynetd": {
			Title:       "按服务规范重启 mynetd 守护进程",
			KBRef:       "troubleshoot-connectivity.md §1（步骤 A 软件与配置完整）",
			BackupPlan:  "无配置文件改写，仅平滑重启守护进程",
			RollbackCmd: "systemctl status mynetd || /etc/init.d/mynet status",
		},
	}
)

type tuningActionMeta struct {
	Title       string
	KBRef       string
	NeedsIface  bool
	BackupPlan  string
	RollbackCmd string
}

type kbDiagnosticFinding struct {
	Severity          string         `json:"severity"` // critical | warning | info
	Step              string         `json:"step"`     // A | B | C | D | E | TUNING
	Code              string         `json:"code"`
	Title             string         `json:"title"`
	Detail            string         `json:"detail"`
	KBRef             string         `json:"kb_ref"`
	RecommendedAction string         `json:"recommended_action,omitempty"`
	RecommendedParams map[string]any `json:"recommended_params,omitempty"`
}

type kbMatchResult struct {
	ID      string   `json:"id"`
	Title   string   `json:"title"`
	Source  string   `json:"source"`
	Tags    []string `json:"tags,omitempty"`
	Snippet string   `json:"snippet"`
	Origin  string   `json:"origin"` // tips_kb | contributed_kb
	Score   int      `json:"score"`
}

func mcpKBTroubleshootToolDefinitions() []mcpToolDef {
	return []mcpToolDef{
		{
			Name:        "diagnose_network_tuning",
			Description: "只读执行 MyNet 连通性排查五步法（A-E）与 TCP/隧道调优体检（BBR、GRO/GSO/TSO、PMTU/MTU/MSS、防火墙转发与对端包长二分），支持本机与远端 SSH/OrbStack，自动联动本地与已沉淀知识库返回根因线索与可执行白名单调优建议。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"scope": map[string]any{
						"type":        "string",
						"enum":        []string{"local", "remote"},
						"description": "排查范围：local（本机，默认）或 remote（远端 SSH/OrbStack，传入 target 时自动识别为 remote）",
					},
					"transport": map[string]any{
						"type":        "string",
						"enum":        []string{"ssh", "orb"},
						"description": "远端连接方式：ssh（默认）或 orb",
					},
					"target": map[string]any{
						"type":        "string",
						"description": "可选：远端 SSH 目标（user@host）或 OrbStack 虚拟机名",
					},
					"port": map[string]any{
						"type":        "integer",
						"description": "可选：SSH 端口（默认 22）",
					},
					"local_user": map[string]any{
						"type":        "string",
						"description": "可选：本机执行 ssh/orb 的非特权用户名",
					},
					"peer_ip": map[string]any{
						"type":        "string",
						"description": "可选：待排查的对端或目标 IP（用于步骤 D 路由核对、PMTU 缓存检测与 50/288/290/1372 字节包长二分）",
					},
					"symptom": map[string]any{
						"type":        "string",
						"enum":        []string{"auto", "unreachable", "slow_one_way", "tls_timeout", "high_loss", "ssh_hang"},
						"description": "可选：症状分类（auto/unreachable/slow_one_way/tls_timeout/high_loss/ssh_hang）",
					},
					"timeout_sec": map[string]any{
						"type":        "integer",
						"description": "可选：诊断超时秒数（默认 15，范围 5..45）",
					},
				},
			},
		},
		{
			Name:        "apply_network_tuning",
			Description: "在本机或远端节点执行固定白名单内的网络调优与修复动作（enable_bbr / enable_pmtu_probing / disable_gro / enable_mss_clamp / enable_ip_forward / apply_routes / restart_gnb / restart_mynetd）。零任意命令执行，未传 confirm=true 时仅返回变更预览、备份计划与回滚命令；传 confirm=true 后自动备份、应用并验证。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"operation_id": map[string]any{"type": "string", "description": "本机 PMTU 预览返回的操作号"},
					"peer_node_id": map[string]any{"type": "string", "description": "本机 PMTU 前后复测的已管理设备 ID"},
					"action": map[string]any{
						"type":        "string",
						"enum":        []string{"enable_bbr", "enable_pmtu_probing", "disable_gro", "enable_mss_clamp", "enable_ip_forward", "apply_routes", "restart_gnb", "restart_mynetd"},
						"description": "固定白名单调优/修复动作 ID",
					},
					"scope": map[string]any{
						"type":        "string",
						"enum":        []string{"local", "remote"},
						"description": "执行范围：local（默认）或 remote（传 target 时自动识别为 remote）",
					},
					"transport": map[string]any{
						"type":        "string",
						"enum":        []string{"ssh", "orb"},
						"description": "远端连接方式：ssh（默认）或 orb",
					},
					"target": map[string]any{
						"type":        "string",
						"description": "远端 SSH 目标（user@host）或 OrbStack 虚拟机名（scope=remote 时必填）",
					},
					"port": map[string]any{
						"type":        "integer",
						"description": "可选：SSH 端口（默认 22）",
					},
					"local_user": map[string]any{
						"type":        "string",
						"description": "可选：本机执行 ssh/orb 的非特权用户名",
					},
					"iface": map[string]any{
						"type":        "string",
						"description": "网卡名（disable_gro 时必填，如 eth0 / ens18；enable_mss_clamp 可选指定隧道口，默认 gnb_tun）",
					},
					"confirm": map[string]any{
						"type":        "boolean",
						"description": "必须为 true 才会实际修改系统配置；默认 false 仅做只读预检与预览",
					},
					"timeout_sec": map[string]any{
						"type":        "integer",
						"description": "可选：执行超时秒数（默认 25，范围 5..60）",
					},
				},
				"required": []string{"action"},
			},
		},
		{
			Name:        "contribute_kb_case",
			Description: "将排查并验证解决成功的故障/调优经验自动脱敏并沉淀到本机知识库（生成公开级 Markdown 与可检索 JSON 块，供后续排障自动命中及提交至官方知识库）。默认 anonymize_network=true 自动匿名化 IP 与 SSH 地址；未传 confirm=true 时先返回脱敏预览等待用户确认。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"title": map[string]any{
						"type":        "string",
						"description": "经验标题（简洁清晰，如「OpenWrt 网关关闭 virtio GRO 解决单向慢速」）",
					},
					"symptom": map[string]any{
						"type":        "string",
						"description": "故障现象与复现条件",
					},
					"root_cause": map[string]any{
						"type":        "string",
						"description": "定位到的根因",
					},
					"solution": map[string]any{
						"type":        "string",
						"description": "生效的修复或调优方案",
					},
					"environment": map[string]any{
						"type":        "string",
						"description": "可选：环境概要（如 Linux/OpenWrt/macOS、GNB 版本等）",
					},
					"checks_performed": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "可选：排查取证步骤列表",
					},
					"tuning_applied": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "可选：执行的白名单调优动作或命令摘要",
					},
					"verification_result": map[string]any{
						"type":        "string",
						"description": "可选：修复后的验证指标（如吞吐提升、丢包归零、TLS 40/40 成功）",
					},
					"tags": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "可选：标签（如 bbr, gro, pmtu, mss, firewall, route）",
					},
					"related_kb": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "可选：关联官方知识库文档（如 tcp-tunnel-experience.md）",
					},
					"anonymize_network": map[string]any{
						"type":        "boolean",
						"description": "是否自动匿名化内网/公网 IP 与 SSH 地址（默认 true，强烈建议开启）",
					},
					"confirm": map[string]any{
						"type":        "boolean",
						"description": "true=确认写入本机知识库；false（默认）=仅生成脱敏预览供用户审阅",
					},
				},
				"required": []string{"title", "symptom", "root_cause", "solution"},
			},
		},
	}
}

func (s *Server) executeMCPKBTroubleshootTool(name string, args map[string]any) (any, bool, bool) {
	switch name {
	case "diagnose_network_tuning":
		out, isErr := s.mcpDiagnoseNetworkTuning(args)
		return out, isErr, true
	case "apply_network_tuning":
		out, isErr := s.mcpApplyNetworkTuning(args)
		return out, isErr, true
	case "contribute_kb_case":
		out, isErr := s.mcpContributeKBCase(args)
		return out, isErr, true
	default:
		return nil, false, false
	}
}

func (s *Server) mcpDiagnoseNetworkTuning(args map[string]any) (any, bool) {
	target := strings.TrimSpace(strArg(args, "target"))
	scope := strings.ToLower(strings.TrimSpace(strArg(args, "scope")))
	if scope == "" {
		if target != "" {
			scope = "remote"
		} else {
			scope = "local"
		}
	}
	if scope != "local" && scope != "remote" {
		return map[string]any{"error": "scope 仅支持 local 或 remote"}, true
	}

	transport := strings.ToLower(strings.TrimSpace(strArg(args, "transport")))
	if transport == "" {
		transport = "ssh"
	}
	port := intArg(args, "port", 22)
	if port <= 0 || port > 65535 {
		return map[string]any{"error": "port 必须在 1..65535 之间"}, true
	}
	localUser := strings.TrimSpace(strArg(args, "local_user"))
	peerIP := strings.TrimSpace(strArg(args, "peer_ip"))
	if peerIP != "" && net.ParseIP(peerIP) == nil {
		return map[string]any{"error": fmt.Sprintf("peer_ip %q 不是合法 IP 地址", peerIP)}, true
	}
	symptom := strings.ToLower(strings.TrimSpace(strArg(args, "symptom")))
	if symptom == "" {
		symptom = "auto"
	}

	timeoutSec := intArg(args, "timeout_sec", defaultDiagTimeoutSec)
	if timeoutSec < 5 {
		timeoutSec = 5
	}
	if timeoutSec > maxDiagTimeoutSec {
		timeoutSec = maxDiagTimeoutSec
	}

	if scope == "remote" {
		if target == "" {
			return map[string]any{
				"needs_input": true,
				"message":     "请提供要排查调优的远端节点 SSH 地址或 OrbStack 虚拟机名。",
				"questions": []remoteDeployQuestion{
					{
						Field:     "transport",
						Prompt:    "连接方式",
						InputType: "select",
						Required:  true,
						Default:   transport,
						Options: []remoteDeployOption{
							{Value: "ssh", Label: "SSH (user@host)"},
							{Value: "orb", Label: "OrbStack 虚拟机"},
						},
					},
					{
						Field:          "target",
						Prompt:         "目标主机地址",
						InputType:      "text",
						Required:       true,
						ValidationHint: "例如：root@192.168.100.2",
					},
					{
						Field:          "peer_ip",
						Prompt:         "待测对端或目标 IP（可选）",
						InputType:      "text",
						ValidationHint: "例如：10.182.236.180",
					},
				},
			}, false
		}
		if err := validateRemoteTarget(transport, target); err != nil {
			return map[string]any{"error": err.Error()}, true
		}
	}

	script := buildNetworkTuningDiagScript(peerIP)
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	defer cancel()

	start := time.Now()
	var rawOut string
	var err error
	if scope == "remote" {
		execFn := runRemoteShell
		if mcpRemoteExecOverride != nil {
			execFn = mcpRemoteExecOverride
		}
		rawOut, err = execFn(ctx, transport, target, port, localUser, "", script)
	} else {
		rawOut, err = runLocalShellDiag(ctx, script)
	}
	elapsedMS := time.Since(start).Milliseconds()
	if err != nil {
		resp := map[string]any{
			"scope":      scope,
			"error":      redactSecretsString(truncateOutput(err.Error(), 600)),
			"latency_ms": elapsedMS,
		}
		if scope == "remote" && transport == "ssh" {
			resp["ssh_setup_guide"] = buildSSHKeySetupGuide(target, port, false, err)
		}
		return resp, true
	}

	facts := parseKeyValueLines(redactSecretsString(rawOut))
	findings, queryKeywords := analyzeNetworkTuningFindings(facts, peerIP, symptom, scope, target, transport, port)
	kbHits := searchLocalKBAndContributions(utils.LocalConfDir(), queryKeywords, 4)

	overall := "healthy"
	for _, f := range findings {
		if f.Severity == "critical" {
			overall = "critical"
			break
		}
		if f.Severity == "warning" && overall == "healthy" {
			overall = "warning"
		}
	}

	return map[string]any{
		"scope":               scope,
		"target":              target,
		"peer_ip":             peerIP,
		"symptom":             symptom,
		"overall_status":      overall,
		"latency_ms":          elapsedMS,
		"checked_at":          time.Now().UTC().Format(time.RFC3339),
		"facts":               facts,
		"findings":            findings,
		"findings_count":      len(findings),
		"matched_kb_articles": kbHits,
		"five_step_reference": "troubleshoot-connectivity.md（A 软件配置 → B 密钥交换 → C 邻接宣告 → D 系统路由 → E 防火墙与回程）+ tcp-tunnel-experience.md（GRO / PMTU-MSS / BBR）",
	}, false
}

func validateRemoteTarget(transport, target string) error {
	if transport != "ssh" && transport != "orb" {
		return fmt.Errorf("transport 仅支持 ssh 或 orb")
	}
	if transport == "ssh" {
		if err := validateSSHTarget(target); err != nil {
			return fmt.Errorf("SSH 目标格式不合法：%v", err)
		}
		return nil
	}
	if !orbTargetPattern.MatchString(target) {
		return fmt.Errorf("OrbStack 虚拟机名格式不合法")
	}
	return nil
}

func runLocalShellDiag(ctx context.Context, script string) (string, error) {
	if localDiagExecOverride != nil {
		return localDiagExecOverride(ctx, script)
	}
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", script)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	combined := strings.TrimSpace(stdout.String())
	if err != nil {
		if combined != "" {
			return combined, nil
		}
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg == "" {
			errMsg = err.Error()
		}
		return "", fmt.Errorf("本机诊断执行失败：%s", errMsg)
	}
	return combined, nil
}

func buildNetworkTuningDiagScript(peerIP string) string {
	var b strings.Builder
	b.WriteString("set +e\n")
	b.WriteString("OS=$(uname -s 2>/dev/null)\n")
	b.WriteString("echo \"os=${OS:-unknown}\"\n")
	b.WriteString("echo \"arch=$(uname -m 2>/dev/null)\"\n")
	b.WriteString("echo \"kernel=$(uname -r 2>/dev/null)\"\n")
	b.WriteString("if [ -f /etc/openwrt_release ]; then echo \"distro=openwrt\"; elif [ -f /etc/os-release ]; then echo \"distro=$(grep '^ID=' /etc/os-release | head -n1 | cut -d= -f2 | tr -d '\"')\"; else echo \"distro=unknown\"; fi\n")

	// Step A: 进程与隧道口 / MTU
	b.WriteString("if pgrep -x mynetd >/dev/null 2>&1 || ps 2>/dev/null | grep -E '[m]ynetd' >/dev/null 2>&1; then echo \"mynetd_running=true\"; else echo \"mynetd_running=false\"; fi\n")
	b.WriteString("GNB_CMD=$(ps -eo args 2>/dev/null | grep -E '(^|/)gnb ' | grep -v grep | head -n1 || ps 2>/dev/null | grep -E '[g]nb ' | head -n1)\n")
	b.WriteString("if [ -n \"$GNB_CMD\" ]; then echo \"gnb_running=true\"; else echo \"gnb_running=false\"; fi\n")
	b.WriteString("CONF_DIR=$(printf '%s' \"$GNB_CMD\" | sed -n 's/.* -c \\([^ ]*\\).*/\\1/p')\n")
	b.WriteString("if [ -n \"$CONF_DIR\" ] && [ -d \"$CONF_DIR\" ]; then\n")
	b.WriteString("  echo \"gnb_conf_ok=true\"\n")
	b.WriteString("  [ -f \"$CONF_DIR/node.conf\" ] && echo \"has_node_conf=true\" || echo \"has_node_conf=false\"\n")
	b.WriteString("  [ -f \"$CONF_DIR/route.conf\" ] && echo \"has_route_conf=true\" || echo \"has_route_conf=false\"\n")
	b.WriteString("  [ -f \"$CONF_DIR/address.conf\" ] && echo \"has_address_conf=true\" || echo \"has_address_conf=false\"\n")
	b.WriteString("  PUB_CNT=$(ls \"$CONF_DIR/ed25519\"/*.public 2>/dev/null | wc -l | tr -d ' ')\n")
	b.WriteString("  echo \"ed25519_pub_count=${PUB_CNT:-0}\"\n")
	b.WriteString("  ZIP_VAL=$(grep -E '^zip[[:space:]]' \"$CONF_DIR/node.conf\" 2>/dev/null | head -n1 | tr '\\r\\n' ' ')\n")
	b.WriteString("  echo \"node_zip=${ZIP_VAL:-unset}\"\n")
	b.WriteString("fi\n")

	// 隧道网卡与 MTU
	b.WriteString("TUN_IF=\"\"\n")
	b.WriteString("TUN_MTU=\"\"\n")
	b.WriteString("if command -v ip >/dev/null 2>&1; then\n")
	b.WriteString("  TUN_IF=$(ip -o link show 2>/dev/null | awk -F': ' '$2 ~ /^(gnb|wg|tun)/ {print $2}' | cut -d@ -f1 | head -n1)\n")
	b.WriteString("  if [ -n \"$TUN_IF\" ]; then TUN_MTU=$(ip link show dev \"$TUN_IF\" 2>/dev/null | sed -n 's/.*mtu \\([0-9]*\\).*/\\1/p' | head -n1); fi\n")
	b.WriteString("elif command -v ifconfig >/dev/null 2>&1; then\n")
	b.WriteString("  TUN_IF=$(ifconfig 2>/dev/null | awk -F: '/^(gnb|utun|tun)/ {print $1}' | head -n1)\n")
	b.WriteString("  if [ -n \"$TUN_IF\" ]; then TUN_MTU=$(ifconfig \"$TUN_IF\" 2>/dev/null | sed -n 's/.*mtu \\([0-9]*\\).*/\\1/p' | head -n1); fi\n")
	b.WriteString("fi\n")
	b.WriteString("echo \"tunnel_iface=${TUN_IF:-none}\"\n")
	b.WriteString("echo \"tunnel_mtu=${TUN_MTU:-unknown}\"\n")

	// Linux 内核参数：BBR / qdisc / ip_forward / PMTU probing / GRO / MSS clamp
	b.WriteString("if [ \"$OS\" = \"Linux\" ]; then\n")
	b.WriteString("  echo \"tcp_cc=$(cat /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null || echo unknown)\"\n")
	b.WriteString("  echo \"tcp_cc_avail=$(cat /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null || echo unknown)\"\n")
	b.WriteString("  echo \"default_qdisc=$(cat /proc/sys/net/core/default_qdisc 2>/dev/null || echo unknown)\"\n")
	b.WriteString("  echo \"ip_forward=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo unknown)\"\n")
	b.WriteString("  echo \"tcp_mtu_probing=$(cat /proc/sys/net/ipv4/tcp_mtu_probing 2>/dev/null || echo unknown)\"\n")
	b.WriteString("  PHYS_IF=$(ip route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i==\"dev\"){print $(i+1); exit}}')\n")
	b.WriteString("  if [ -z \"$PHYS_IF\" ]; then PHYS_IF=$(ip -o link show 2>/dev/null | awk -F': ' '$2 ~ /^(eth|ens|enp)/ {print $2}' | cut -d@ -f1 | head -n1); fi\n")
	b.WriteString("  echo \"phys_iface=${PHYS_IF:-none}\"\n")
	b.WriteString("  if [ -n \"$PHYS_IF\" ] && command -v ethtool >/dev/null 2>&1; then\n")
	b.WriteString("    GRO=$(ethtool -k \"$PHYS_IF\" 2>/dev/null | awk -F': ' '/^generic-receive-offload:/ {print $2}' | awk '{print $1}')\n")
	b.WriteString("    GSO=$(ethtool -k \"$PHYS_IF\" 2>/dev/null | awk -F': ' '/^generic-segmentation-offload:/ {print $2}' | awk '{print $1}')\n")
	b.WriteString("    TSO=$(ethtool -k \"$PHYS_IF\" 2>/dev/null | awk -F': ' '/^tcp-segmentation-offload:/ {print $2}' | awk '{print $1}')\n")
	b.WriteString("    echo \"phys_gro=${GRO:-unknown}\"\n")
	b.WriteString("    echo \"phys_gso=${GSO:-unknown}\"\n")
	b.WriteString("    echo \"phys_tso=${TSO:-unknown}\"\n")
	b.WriteString("  fi\n")
	b.WriteString("  MSS_CLAMP=\"absent\"\n")
	b.WriteString("  if command -v uci >/dev/null 2>&1; then\n")
	b.WriteString("    if uci show firewall 2>/dev/null | grep -E \"mtu_fix='1'\" >/dev/null 2>&1; then echo \"openwrt_mtu_fix_any=true\"; fi\n")
	b.WriteString("    if uci show firewall 2>/dev/null | grep -i \"mynet\" >/dev/null 2>&1; then\n")
	b.WriteString("      MYNET_Z=$(uci show firewall 2>/dev/null | awk -F. '/name=.mynet./ {print $2; exit}')\n")
	b.WriteString("      if [ -n \"$MYNET_Z\" ]; then\n")
	b.WriteString("        MFIX=$(uci get firewall.${MYNET_Z}.mtu_fix 2>/dev/null || echo 0)\n")
	b.WriteString("        echo \"openwrt_mynet_mtu_fix=${MFIX}\"\n")
	b.WriteString("        [ \"$MFIX\" = \"1\" ] && MSS_CLAMP=\"present\"\n")
	b.WriteString("      fi\n")
	b.WriteString("    fi\n")
	b.WriteString("  fi\n")
	b.WriteString("  if [ \"$MSS_CLAMP\" = \"absent\" ] && command -v nft >/dev/null 2>&1; then\n")
	b.WriteString("    if nft list ruleset 2>/dev/null | grep -E 'maxseg size set' >/dev/null 2>&1; then MSS_CLAMP=\"present\"; fi\n")
	b.WriteString("  fi\n")
	b.WriteString("  if [ \"$MSS_CLAMP\" = \"absent\" ] && [ -r /proc/sys/net/ipv4/tcp_mtu_probing ] && [ \"$(cat /proc/sys/net/ipv4/tcp_mtu_probing 2>/dev/null)\" != \"0\" ]; then MSS_CLAMP=\"pmtu_probing\"; fi\n")
	b.WriteString("  echo \"mss_clamp=${MSS_CLAMP}\"\n")
	b.WriteString("fi\n")

	// Step D + PMTU / zip 包长二分探测（仅在传入合法 peerIP 时）
	if peerIP != "" {
		b.WriteString(fmt.Sprintf("if command -v ip >/dev/null 2>&1; then\n  RT=$(ip route get %s 2>/dev/null | tr '\\r\\n' ' ')\n  echo \"peer_route=${RT:-none}\"\nelif command -v route >/dev/null 2>&1; then\n  RT=$(route -n get %s 2>/dev/null | grep -E 'interface:|gateway:' | tr '\\r\\n' ' ')\n  echo \"peer_route=${RT:-none}\"\nfi\n", peerIP, peerIP))
		b.WriteString(fmt.Sprintf("for sz in 50 288 290 1372; do\n  if ping -c 1 -W 2 -s $sz %s >/dev/null 2>&1; then echo \"ping_${sz}=ok\"; else echo \"ping_${sz}=fail\"; fi\ndone\n", peerIP))
	}
	return b.String()
}

func analyzeNetworkTuningFindings(
	facts map[string]string,
	peerIP, symptom, scope, target, transport string,
	port int,
) ([]kbDiagnosticFinding, []string) {
	var findings []kbDiagnosticFinding
	kwSet := map[string]bool{}
	addKW := func(words ...string) {
		for _, w := range words {
			w = strings.ToLower(strings.TrimSpace(w))
			if w != "" {
				kwSet[w] = true
			}
		}
	}

	baseParams := func() map[string]any {
		p := map[string]any{"scope": scope}
		if scope == "remote" {
			p["transport"] = transport
			p["target"] = target
			if transport == "ssh" && port != 22 {
				p["port"] = port
			}
		}
		return p
	}

	// Step A: 守护进程 / 隧道进程 / 配置文件完整性
	if facts["mynetd_running"] == "false" {
		p := baseParams()
		findings = append(findings, kbDiagnosticFinding{
			Severity:          "critical",
			Step:              "A",
			Code:              "mynetd_down",
			Title:             "mynetd 守护进程未运行",
			Detail:            "步骤 A 未检测到 mynetd 进程，可能导致配置同步、心跳与本机 API 中断。",
			KBRef:             "troubleshoot-connectivity.md §1（步骤 A 软件与配置完整）",
			RecommendedAction: "restart_mynetd",
			RecommendedParams: p,
		})
		addKW("mynetd", "service", "step-a")
	}
	if facts["gnb_running"] == "false" {
		p := baseParams()
		findings = append(findings, kbDiagnosticFinding{
			Severity:          "critical",
			Step:              "A",
			Code:              "gnb_down",
			Title:             "GNB 隧道进程未运行",
			Detail:            "步骤 A 未检测到 gnb 进程，请核对 node.conf / route.conf 是否齐全后按服务规范重启。",
			KBRef:             "troubleshoot-connectivity.md §1（步骤 A 软件与配置完整）",
			RecommendedAction: "restart_gnb",
			RecommendedParams: p,
		})
		addKW("gnb", "route.conf", "service")
	}
	if facts["has_route_conf"] == "false" || facts["has_address_conf"] == "false" {
		findings = append(findings, kbDiagnosticFinding{
			Severity: "critical",
			Step:     "C",
			Code:     "missing_gnb_conf",
			Title:    "GNB 邻接或路由宣告文件缺失",
			Detail:   fmt.Sprintf("has_route_conf=%s, has_address_conf=%s；缺少 route.conf 会导致 gnb 退出或无地址归属。", facts["has_route_conf"], facts["has_address_conf"]),
			KBRef:    "troubleshoot-connectivity.md §3（步骤 C 邻接/网络宣告）",
		})
		addKW("route.conf", "address.conf", "indirect")
	}

	// Step D: 对端系统路由 & PMTU 缓存 & 包长二分
	if peerRoute := facts["peer_route"]; peerRoute != "" {
		low := strings.ToLower(peerRoute)
		if !strings.Contains(low, "gnb") && !strings.Contains(low, "utun") && !strings.Contains(low, "wg") && !strings.Contains(low, "tun") {
			p := baseParams()
			findings = append(findings, kbDiagnosticFinding{
				Severity:          "critical",
				Step:              "D",
				Code:              "route_bypass_tunnel",
				Title:             fmt.Sprintf("到 %s 的系统路由未走隧道口", peerIP),
				Detail:            fmt.Sprintf("当前路由为：%s（未指向 gnb_tun/utun/wg 隧道口，疑似旁路或未执行 apply --auto）。", peerRoute),
				KBRef:             "troubleshoot-connectivity.md §4（步骤 D 系统路由可达）",
				RecommendedAction: "apply_routes",
				RecommendedParams: p,
			})
			addKW("route", "apply", "bypass")
		}
		if strings.Contains(low, "cache") && strings.Contains(low, "mtu") {
			p := baseParams()
			if tun := facts["tunnel_iface"]; tun != "" && tun != "none" {
				p["iface"] = tun
			}
			findings = append(findings, kbDiagnosticFinding{
				Severity:          "warning",
				Step:              "D",
				Code:              "pmtu_cache_detected",
				Title:             "检测到 PMTU 降级缓存（疑似路径 MTU 黑洞）",
				Detail:            fmt.Sprintf("ip route get 出现 cache mtu 记录（%s），缓存过期后可能再次触发 TLS/下载偶发超时。", peerRoute),
				KBRef:             "tcp-tunnel-experience.md §2（PMTU 黑洞 + 网关缺 MSS clamp）",
				RecommendedAction: "enable_mss_clamp",
				RecommendedParams: p,
			})
			addKW("pmtu", "mtu", "mss")
		}
	}

	// Step E: zip 对等 vs MTU 包长二分判据
	if facts["ping_50"] == "ok" && facts["ping_288"] == "ok" && facts["ping_290"] == "fail" {
		findings = append(findings, kbDiagnosticFinding{
			Severity: "critical",
			Step:     "E",
			Code:     "zip_parity_mismatch",
			Title:    "小包通、>288B 大包突断（高度疑似 zip/crypto 对等配置不一致）",
			Detail:   fmt.Sprintf("50B/288B ping 正常，290B 失败（当前 node_zip=%s）。请两端对齐 zip auto + zip-level -1 并执行 mynet config parity。", facts["node_zip"]),
			KBRef:    "troubleshoot-connectivity.md §5.3（对等配置 zip/crypto）",
		})
		addKW("zip", "parity", "ssh")
	} else if facts["ping_50"] == "ok" && facts["ping_290"] == "ok" && facts["ping_1372"] == "fail" {
		p := baseParams()
		if tun := facts["tunnel_iface"]; tun != "" && tun != "none" {
			p["iface"] = tun
		}
		findings = append(findings, kbDiagnosticFinding{
			Severity:          "warning",
			Step:              "D",
			Code:              "large_packet_mtu_drop",
			Title:             "1372B 大包丢弃（隧道 MTU / MSS Clamp 异常）",
			Detail:            fmt.Sprintf("290B 正常但 1372B 丢包（tunnel_mtu=%s），建议检查网关双向 MSS clamp 与 tcp_mtu_probing。", facts["tunnel_mtu"]),
			KBRef:             "tcp-tunnel-experience.md §2（PMTU 黑洞 + 网关缺 MSS clamp）",
			RecommendedAction: "enable_mss_clamp",
			RecommendedParams: p,
		})
		addKW("mtu", "pmtu", "mss")
	}

	// Linux 调优与网关转发检查
	if facts["os"] == "Linux" {
		// 1. BBR
		cc := facts["tcp_cc"]
		qdisc := facts["default_qdisc"]
		if cc != "" && cc != "unknown" && cc != "bbr" {
			p := baseParams()
			availNote := ""
			if strings.Contains(facts["tcp_cc_avail"], "bbr") {
				availNote = "（内核已支持 bbr，可直接一键启用）"
			} else {
				availNote = "（需加载 tcp_bbr 模块或安装 kmod-tcp-bbr）"
			}
			findings = append(findings, kbDiagnosticFinding{
				Severity:          "warning",
				Step:              "TUNING",
				Code:              "bbr_disabled",
				Title:             fmt.Sprintf("未启用 TCP BBR（当前拥塞控制：%s，队列：%s）", cc, qdisc),
				Detail:            "跨运营商或高丢包链路下 cubic 易触发拥塞窗口塌缩；启用 BBR + fq 可显著稳定吞吐" + availNote + "。",
				KBRef:             "tcp-tunnel-experience.md §3（BBR + TCP_NODELAY 应对跨网丢包）",
				RecommendedAction: "enable_bbr",
				RecommendedParams: p,
			})
			addKW("bbr", "cubic", "qdisc")
		}

		// 2. GRO 跨 TUN 转发风险
		if facts["phys_gro"] == "on" && facts["tunnel_iface"] != "" && facts["tunnel_iface"] != "none" {
			sev := "info"
			if facts["ip_forward"] == "1" || facts["distro"] == "openwrt" || symptom == "slow_one_way" {
				sev = "warning"
			}
			p := baseParams()
			if phys := facts["phys_iface"]; phys != "" && phys != "none" {
				p["iface"] = phys
			}
			findings = append(findings, kbDiagnosticFinding{
				Severity:          sev,
				Step:              "TUNING",
				Code:              "gro_enabled_on_tunnel_router",
				Title:             fmt.Sprintf("物理/虚拟网卡 %s 已开启 GRO（跨 TUN 转发存在校验和损坏风险）", facts["phys_iface"]),
				Detail:            "当节点作为网关把物理机流量 NAT/转发进 TUN（如 gnb_tun）时，GRO 合并大包可能导致接收端 TCP checksum incorrect 与单向极慢。关闭 GRO 不影响发包方向 GSO/TSO。",
				KBRef:             "tcp-tunnel-experience.md §1（GRO → GSO 大包进 TUN 校验和损坏）",
				RecommendedAction: "disable_gro",
				RecommendedParams: p,
			})
			addKW("gro", "gso", "checksum", "tun")
		}

		// 3. MSS clamp / OpenWrt mtu_fix
		if (facts["openwrt_mynet_mtu_fix"] == "0" || (facts["mss_clamp"] == "absent" && facts["ip_forward"] == "1")) &&
			facts["tunnel_iface"] != "" && facts["tunnel_iface"] != "none" {
			p := baseParams()
			p["iface"] = facts["tunnel_iface"]
			findings = append(findings, kbDiagnosticFinding{
				Severity:          "warning",
				Step:              "E",
				Code:              "missing_mss_clamp",
				Title:             "网关隧道转发缺少 TCP MSS Clamp（mtu_fix）",
				Detail:            fmt.Sprintf("隧道口 %s（MTU %s）开启转发但未检测到 MSS clamp 规则，客户端 1500B SYN 易触发 PMTU 黑洞与 TLS/Git 阵发超时。", facts["tunnel_iface"], facts["tunnel_mtu"]),
				KBRef:             "tcp-tunnel-experience.md §2（PMTU 黑洞 + 网关缺 MSS clamp）",
				RecommendedAction: "enable_mss_clamp",
				RecommendedParams: p,
			})
			addKW("mss", "pmtu", "mtu_fix", "firewall")
		}

		// 4. tcp_mtu_probing
		if facts["tcp_mtu_probing"] == "0" {
			p := baseParams()
			findings = append(findings, kbDiagnosticFinding{
				Severity:          "info",
				Step:              "TUNING",
				Code:              "pmtu_probing_disabled",
				Title:             "内核 tcp_mtu_probing 未开启（当前为 0）",
				Detail:            "建议设为 1（检测到黑洞时启用 PLPMTUD），作为隧道路径 MTU 异常的额外兜底。",
				KBRef:             "tcp-tunnel-experience.md §2（PMTU 黑洞）",
				RecommendedAction: "enable_pmtu_probing",
				RecommendedParams: p,
			})
			addKW("pmtu", "mtu")
		}

		// 5. ip_forward
		if facts["ip_forward"] == "0" && (facts["distro"] == "openwrt" || symptom == "unreachable") {
			p := baseParams()
			findings = append(findings, kbDiagnosticFinding{
				Severity:          "warning",
				Step:              "E",
				Code:              "ip_forward_disabled",
				Title:             "内核 IPv4 转发未开启（ip_forward=0）",
				Detail:            "若该节点承担旁路网关或子网转发角色，必须开启 net.ipv4.ip_forward=1。",
				KBRef:             "troubleshoot-connectivity.md §5（防火墙放行 + 回程）",
				RecommendedAction: "enable_ip_forward",
				RecommendedParams: p,
			})
			addKW("firewall", "forward", "route")
		}
	}

	if symptom != "" && symptom != "auto" {
		switch symptom {
		case "slow_one_way":
			addKW("gro", "checksum", "mtu")
		case "tls_timeout":
			addKW("pmtu", "mss", "mtu")
		case "high_loss":
			addKW("bbr", "cubic", "nodelay")
		case "ssh_hang":
			addKW("zip", "parity", "mtu")
		case "unreachable":
			addKW("route", "firewall", "key512")
		}
	}
	if len(kwSet) == 0 {
		addKW("bbr", "pmtu", "route", "gnb")
	}
	keywords := make([]string, 0, len(kwSet))
	for k := range kwSet {
		keywords = append(keywords, k)
	}
	sort.Strings(keywords)
	return findings, keywords
}

// ── Tool 2: apply_network_tuning ────────────────────────────────────────────

func (s *Server) mcpApplyNetworkTuning(args map[string]any) (any, bool) {
	action := strings.ToLower(strings.TrimSpace(strArg(args, "action")))
	meta, ok := validTuningActions[action]
	if !ok {
		return map[string]any{"error": fmt.Sprintf("不支持的调优动作 %q（仅允许白名单动作：enable_bbr / enable_pmtu_probing / disable_gro / enable_mss_clamp / enable_ip_forward / apply_routes / restart_gnb / restart_mynetd）", action)}, true
	}

	target := strings.TrimSpace(strArg(args, "target"))
	scope := strings.ToLower(strings.TrimSpace(strArg(args, "scope")))
	if scope == "" {
		if target != "" {
			scope = "remote"
		} else {
			scope = "local"
		}
	}
	if scope != "local" && scope != "remote" {
		return map[string]any{"error": "scope 仅支持 local 或 remote"}, true
	}

	transport := strings.ToLower(strings.TrimSpace(strArg(args, "transport")))
	if transport == "" {
		transport = "ssh"
	}
	port := intArg(args, "port", 22)
	if port <= 0 || port > 65535 {
		return map[string]any{"error": "port 必须在 1..65535 之间"}, true
	}
	localUser := strings.TrimSpace(strArg(args, "local_user"))
	iface := strings.TrimSpace(strArg(args, "iface"))
	if meta.NeedsIface && iface == "" {
		return map[string]any{"error": fmt.Sprintf("%s 必须提供合法的网卡名 iface（例如 eth0）", action)}, true
	}
	if iface != "" && !ifaceNamePattern.MatchString(iface) {
		return map[string]any{"error": fmt.Sprintf("网卡名 iface %q 格式不合法", iface)}, true
	}
	if action == "enable_mss_clamp" && iface == "" {
		iface = "gnb_tun"
	}

	if scope == "remote" {
		if target == "" {
			return map[string]any{"error": "scope=remote 时必须提供 target（user@host 或 OrbStack 虚拟机名）"}, true
		}
		if err := validateRemoteTarget(transport, target); err != nil {
			return map[string]any{"error": err.Error()}, true
		}
	}

	confirm, _ := args["confirm"].(bool)
	if args["operation_id"] != nil && (action != "enable_pmtu_probing" || scope != "local") {
		return netError("操作号仅适用于已预览的本机 PMTU 设置")
	}
	if action == "enable_pmtu_probing" && scope == "local" {
		s.network.tuningMu.Lock()
		defer s.network.tuningMu.Unlock()
		if target != "" {
			return netError("本机调优不能包含远端目标")
		}
		if !confirm {
			return s.previewTuning(args, &pmtuSnapshot{setting: probeSetting, config: probeConfig})
		}
		op, release := s.network.acquire(args)
		if op == nil {
			return netError("请先生成本机调优预览")
		}
		defer release()
		if op.kind != "pmtu" {
			return netError("操作不匹配")
		}
		return op.tune("apply_network_tuning", true)
	}
	cmdPreview, execScript := buildWhitelistedTuningScript(action, iface)
	rollback := strings.ReplaceAll(meta.RollbackCmd, "<iface>", iface)

	if !confirm {
		return map[string]any{
			"dry_run":          true,
			"preflight_ok":     true,
			"action":           action,
			"title":            meta.Title,
			"scope":            scope,
			"transport":        transport,
			"target":           target,
			"port":             port,
			"iface":            iface,
			"commands_preview": cmdPreview,
			"backup_plan":      meta.BackupPlan,
			"rollback_hint":    rollback,
			"kb_ref":           meta.KBRef,
			"message":          "已生成白名单调优预检方案（尚未修改系统）。请用户确认后传入 confirm=true 执行。",
		}, false
	}

	timeoutSec := intArg(args, "timeout_sec", defaultTuningTimeoutSec)
	if timeoutSec < 5 {
		timeoutSec = 5
	}
	if timeoutSec > maxTuningTimeoutSec {
		timeoutSec = maxTuningTimeoutSec
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	defer cancel()

	var out string
	var err error
	if scope == "remote" {
		execFn := runRemoteShell
		if mcpRemoteExecOverride != nil {
			execFn = mcpRemoteExecOverride
		}
		out, err = execFn(ctx, transport, target, port, localUser, "", execScript)
	} else {
		out, err = runLocalShellDiag(ctx, execScript)
	}
	if err != nil {
		return map[string]any{
			"success":       false,
			"action":        action,
			"scope":         scope,
			"target":        target,
			"error":         redactSecretsString(truncateOutput(err.Error(), 600)),
			"rollback_hint": rollback,
		}, true
	}

	cleanOut := redactSecretsString(truncateOutput(out, 1500))
	kv := parseKeyValueLines(cleanOut)
	verified := kv["verify"] == "ok" || kv["verify"] == "true"

	return map[string]any{
		"success":         true,
		"verified":        verified,
		"action":          action,
		"title":           meta.Title,
		"scope":           scope,
		"target":          target,
		"iface":           iface,
		"backup_path":     kv["backup_path"],
		"verify_detail":   kv["verify_detail"],
		"output":          cleanOut,
		"rollback_hint":   rollback,
		"kb_ref":          meta.KBRef,
		"next_suggestion": "若已确认故障解决或性能显著提升，可调用「沉淀排障经验到知识库」将本次脱敏经验写入知识库。",
	}, false
}

func buildWhitelistedTuningScript(action, iface string) ([]string, string) {
	backupInit := `TS=$(date +%Y%m%d_%H%M%S 2>/dev/null || echo now)
BK_DIR="/var/lib/mynet/tuning-backups/${TS}"
mkdir -p "$BK_DIR" 2>/dev/null || { BK_DIR="/tmp/mynet-tuning-backups/${TS}"; mkdir -p "$BK_DIR"; }
echo "backup_path=$BK_DIR"
`
	switch action {
	case "enable_bbr":
		preview := []string{
			"modprobe tcp_bbr || true",
			"写入 /etc/sysctl.d/99-mynet-bbr.conf（default_qdisc=fq, tcp_congestion_control=bbr）",
			"sysctl -w net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr",
		}
		script := "set -e\n" + backupInit + `
[ -f /etc/sysctl.d/99-mynet-bbr.conf ] && cp -a /etc/sysctl.d/99-mynet-bbr.conf "$BK_DIR/" || true
modprobe tcp_bbr 2>/dev/null || true
if [ -d /etc/modules-load.d ]; then echo "tcp_bbr" > /etc/modules-load.d/mynet-bbr.conf 2>/dev/null || true; fi
if [ -d /etc/sysctl.d ]; then
  printf "net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n" > /etc/sysctl.d/99-mynet-bbr.conf
fi
sysctl -w net.core.default_qdisc=fq >/dev/null 2>&1 || true
sysctl -w net.ipv4.tcp_congestion_control=bbr >/dev/null
CUR_CC=$(cat /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null || echo unknown)
echo "verify_detail=tcp_congestion_control=${CUR_CC}"
[ "$CUR_CC" = "bbr" ] && echo "verify=ok" || echo "verify=warn"
`
		return preview, script

	case "enable_pmtu_probing":
		preview := []string{
			"写入 /etc/sysctl.d/99-mynet-pmtu.conf（net.ipv4.tcp_mtu_probing=1）",
			"sysctl -w net.ipv4.tcp_mtu_probing=1",
		}
		script := "set -e\n" + backupInit + `
[ -f /etc/sysctl.d/99-mynet-pmtu.conf ] && cp -a /etc/sysctl.d/99-mynet-pmtu.conf "$BK_DIR/" || true
if [ -d /etc/sysctl.d ]; then echo "net.ipv4.tcp_mtu_probing=1" > /etc/sysctl.d/99-mynet-pmtu.conf; fi
sysctl -w net.ipv4.tcp_mtu_probing=1 >/dev/null
CUR=$(cat /proc/sys/net/ipv4/tcp_mtu_probing 2>/dev/null || echo unknown)
echo "verify_detail=tcp_mtu_probing=${CUR}"
[ "$CUR" = "1" ] && echo "verify=ok" || echo "verify=warn"
`
		return preview, script

	case "disable_gro":
		preview := []string{
			fmt.Sprintf("ethtool -K %s gro off rx-gro-hw off rx-gro-list off", iface),
			"如存在 /etc/rc.local，备份后写入持久化条目",
		}
		script := "set -e\n" + backupInit + fmt.Sprintf(`
IFACE=%q
command -v ethtool >/dev/null 2>&1 || { echo "ethtool 未安装"; exit 1; }
ethtool -k "$IFACE" > "$BK_DIR/ethtool_${IFACE}.before.txt" 2>/dev/null || true
ethtool -K "$IFACE" gro off 2>/dev/null || true
ethtool -K "$IFACE" rx-gro-hw off 2>/dev/null || true
ethtool -K "$IFACE" rx-gro-list off 2>/dev/null || true
if [ -f /etc/rc.local ]; then
  cp -a /etc/rc.local "$BK_DIR/rc.local.bak"
  if ! grep -q "ethtool -K $IFACE gro off" /etc/rc.local; then
    ETH_BIN=$(command -v ethtool)
    sed -i "/^exit 0/i ${ETH_BIN} -K ${IFACE} gro off rx-gro-hw off rx-gro-list off 2>/dev/null || true" /etc/rc.local 2>/dev/null || true
  fi
fi
GRO_NOW=$(ethtool -k "$IFACE" 2>/dev/null | awk -F': ' '/^generic-receive-offload:/ {print $2}' | awk '{print $1}')
echo "verify_detail=${IFACE}_gro=${GRO_NOW}"
[ "$GRO_NOW" = "off" ] && echo "verify=ok" || echo "verify=warn"
`, iface)
		return preview, script

	case "enable_mss_clamp":
		preview := []string{
			"OpenWrt：备份 /etc/config/firewall，对 mynet zone 设置 mtu_fix='1' 并 reload firewall（fw4 原生双向 MSS clamp）",
			"标准 Linux：委托 mynet apply --active --auto 装配 L6 隧道规则并启用 tcp_mtu_probing=1",
		}
		script := "set -e\n" + backupInit + `
if command -v uci >/dev/null 2>&1 && [ -f /etc/config/firewall ]; then
  cp -a /etc/config/firewall "$BK_DIR/firewall.bak"
  MYNET_Z=$(uci show firewall 2>/dev/null | awk -F. '/name=.mynet./ {print $2; exit}')
  if [ -n "$MYNET_Z" ]; then
    uci set firewall.${MYNET_Z}.mtu_fix='1'
    uci commit firewall
    /etc/init.d/firewall reload
    MFIX=$(uci get firewall.${MYNET_Z}.mtu_fix 2>/dev/null || echo 0)
    echo "verify_detail=openwrt_${MYNET_Z}_mtu_fix=${MFIX}"
    [ "$MFIX" = "1" ] && echo "verify=ok" || echo "verify=warn"
    exit 0
  fi
fi
MYNET_BIN=$(command -v mynet 2>/dev/null || ls /usr/local/bin/mynet /usr/bin/mynet /opt/mynet/bin/mynet 2>/dev/null | head -n1)
if [ -n "$MYNET_BIN" ]; then
  "$MYNET_BIN" apply --active --auto
fi
if [ -d /etc/sysctl.d ]; then echo "net.ipv4.tcp_mtu_probing=1" > /etc/sysctl.d/99-mynet-pmtu.conf; fi
sysctl -w net.ipv4.tcp_mtu_probing=1 >/dev/null 2>&1 || true
CUR=$(cat /proc/sys/net/ipv4/tcp_mtu_probing 2>/dev/null || echo unknown)
echo "verify_detail=mynet_apply_and_pmtu_probing=${CUR}"
[ "$CUR" = "1" ] && echo "verify=ok" || echo "verify=warn"
`
		return preview, script

	case "enable_ip_forward":
		preview := []string{
			"写入 /etc/sysctl.d/99-mynet-forward.conf（net.ipv4.ip_forward=1）",
			"sysctl -w net.ipv4.ip_forward=1",
		}
		script := "set -e\n" + backupInit + `
[ -f /etc/sysctl.d/99-mynet-forward.conf ] && cp -a /etc/sysctl.d/99-mynet-forward.conf "$BK_DIR/" || true
if [ -d /etc/sysctl.d ]; then echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-mynet-forward.conf; fi
sysctl -w net.ipv4.ip_forward=1 >/dev/null
CUR=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo unknown)
echo "verify_detail=ip_forward=${CUR}"
[ "$CUR" = "1" ] && echo "verify=ok" || echo "verify=warn"
`
		return preview, script

	case "apply_routes":
		preview := []string{"mynet apply --active --auto"}
		script := `set -e
MYNET_BIN=$(command -v mynet 2>/dev/null || ls /usr/local/bin/mynet /usr/bin/mynet /opt/mynet/bin/mynet 2>/dev/null | head -n1)
[ -n "$MYNET_BIN" ] || { echo "未找到 mynet 命令"; exit 1; }
"$MYNET_BIN" apply --active --auto
echo "verify_detail=apply_routes=done"
echo "verify=ok"
`
		return preview, script

	case "restart_gnb":
		preview := []string{"mynet service restart gnb"}
		script := `set -e
MYNET_BIN=$(command -v mynet 2>/dev/null || ls /usr/local/bin/mynet /usr/bin/mynet /opt/mynet/bin/mynet 2>/dev/null | head -n1)
[ -n "$MYNET_BIN" ] || { echo "未找到 mynet 命令"; exit 1; }
"$MYNET_BIN" service restart gnb
echo "verify_detail=gnb_restarted=true"
echo "verify=ok"
`
		return preview, script

	case "restart_mynetd":
		preview := []string{"systemctl restart mynetd（或 /etc/init.d/mynet restart）"}
		script := `set -e
if command -v systemctl >/dev/null 2>&1; then
  systemctl restart mynetd
  ST=$(systemctl is-active mynetd 2>/dev/null || echo unknown)
  echo "verify_detail=systemctl_mynetd=${ST}"
  [ "$ST" = "active" ] && echo "verify=ok" || echo "verify=warn"
elif [ -x /etc/init.d/mynet ]; then
  /etc/init.d/mynet restart
  echo "verify_detail=initd_mynet=restarted"
  echo "verify=ok"
else
  echo "未找到受支持的 mynetd 服务管理器"
  exit 1
fi
`
		return preview, script
	}
	return nil, ""
}

// ── Tool 3: contribute_kb_case ──────────────────────────────────────────────

func (s *Server) mcpContributeKBCase(args map[string]any) (any, bool) {
	title := strings.TrimSpace(strArg(args, "title"))
	symptom := strings.TrimSpace(strArg(args, "symptom"))
	rootCause := strings.TrimSpace(strArg(args, "root_cause"))
	solution := strings.TrimSpace(strArg(args, "solution"))
	if title == "" || symptom == "" || rootCause == "" || solution == "" {
		return map[string]any{"error": "title、symptom、root_cause、solution 均为必填项"}, true
	}

	anonymize := true
	if raw, ok := args["anonymize_network"].(bool); ok {
		anonymize = raw
	}
	confirm, _ := args["confirm"].(bool)

	sanitize := func(in string) string {
		out := redactSecretsString(strings.TrimSpace(in))
		out = bearerTokenAnonRe.ReplaceAllString(out, "Bearer [redacted]")
		out = kvSecretAnonRe.ReplaceAllString(out, "$1=[redacted]")
		if anonymize {
			out = anonymizeNetworkIdentifiers(out)
		}
		return out
	}

	cleanTitle := sanitize(title)
	cleanSymptom := sanitize(symptom)
	cleanRoot := sanitize(rootCause)
	cleanSol := sanitize(solution)
	cleanEnv := sanitize(strArg(args, "environment"))
	cleanVerify := sanitize(strArg(args, "verification_result"))

	var cleanChecks, cleanTuning, cleanRelated []string
	for _, item := range toStringSlice(args["checks_performed"]) {
		if s := sanitize(item); s != "" {
			cleanChecks = append(cleanChecks, s)
		}
	}
	for _, item := range toStringSlice(args["tuning_applied"]) {
		if s := sanitize(item); s != "" {
			cleanTuning = append(cleanTuning, s)
		}
	}
	for _, item := range toStringSlice(args["related_kb"]) {
		if s := sanitize(item); s != "" {
			cleanRelated = append(cleanRelated, s)
		}
	}

	tags := normalizeKBTags(toStringSlice(args["tags"]), cleanTitle+" "+cleanSymptom+" "+cleanRoot+" "+cleanSol)
	dateStr := time.Now().UTC().Format("2006-01-02")
	slug := makeKBSlug(cleanTitle)
	chunkID := "contrib-" + slug
	baseName := fmt.Sprintf("%s-%s", dateStr, slug)

	md := renderKBContributionMarkdown(cleanTitle, dateStr, cleanEnv, cleanSymptom, cleanChecks, cleanRoot, cleanSol, cleanTuning, cleanVerify, tags, cleanRelated)
	contribDir := filepath.Join(utils.LocalConfDir(), kbContribSubdir)
	mdPath := filepath.Join(contribDir, baseName+".md")
	jsonPath := filepath.Join(contribDir, baseName+".json")

	redactionNotes := []string{"已自动剥离 Token、私钥、PEM 块及 64 位以上十六进制密钥"}
	if anonymize {
		redactionNotes = append(redactionNotes, "已自动匿名化 IPv4 地址（<ip-lan>/<ip-vpn>/<ip-public>）与 SSH user@host")
	}

	if !confirm {
		return map[string]any{
			"dry_run":           true,
			"preflight_ok":      true,
			"id":                chunkID,
			"slug":              slug,
			"title":             cleanTitle,
			"tags":              tags,
			"anonymize_network": anonymize,
			"redaction_notes":   redactionNotes,
			"redacted_markdown": md,
			"save_path_preview": mdPath,
			"message":           "已生成脱敏后的知识库经验草稿（尚未落盘）。请审阅内容并确认后传入 confirm=true 保存。",
		}, false
	}

	sum := sha256.Sum256([]byte(md))
	chunk := tipskb.Chunk{
		ID:    chunkID,
		Title: cleanTitle,
		Tags:  tags,
		Body:  md,
		Source: tipskb.Source{
			File:    "kb_contributions/" + baseName + ".md",
			Section: cleanTitle,
		},
		SHA256: hex.EncodeToString(sum[:]),
	}
	rawJSON, err := json.MarshalIndent(chunk, "", "  ")
	if err != nil {
		return map[string]any{"error": err.Error()}, true
	}

	if err := os.MkdirAll(contribDir, 0o700); err != nil {
		return map[string]any{"error": fmt.Sprintf("创建知识库贡献目录失败：%v", err)}, true
	}
	if err := writeAtomicFile0600(mdPath, []byte(md)); err != nil {
		return map[string]any{"error": fmt.Sprintf("写入 Markdown 失败：%v", err)}, true
	}
	if err := writeAtomicFile0600(jsonPath, rawJSON); err != nil {
		return map[string]any{"error": fmt.Sprintf("写入知识块 JSON 失败：%v", err)}, true
	}

	return map[string]any{
		"success":         true,
		"id":              chunkID,
		"slug":            slug,
		"title":           cleanTitle,
		"tags":            tags,
		"markdown_path":   mdPath,
		"json_path":       jsonPath,
		"indexed_locally": true,
		"message":         "排障经验已脱敏写入本机知识库，后续排障将自动检索命中，Markdown 亦可直接提交至官方知识库。",
	}, false
}

func writeAtomicFile0600(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func anonymizeNetworkIdentifiers(s string) string {
	s = sshTargetAnonRe.ReplaceAllString(s, "<user>@<host>")
	s = ipv4AnonRe.ReplaceAllStringFunc(s, func(raw string) string {
		ip := net.ParseIP(raw)
		if ip == nil {
			return raw
		}
		if ip.IsLoopback() {
			return raw
		}
		v4 := ip.To4()
		if v4 == nil {
			return raw
		}
		if v4[0] == 10 {
			return "<ip-vpn>"
		}
		if (v4[0] == 192 && v4[1] == 168) || (v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31) {
			return "<ip-lan>"
		}
		return "<ip-public>"
	})
	return s
}

func normalizeKBTags(raw []string, fallbackText string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(t string) {
		t = strings.ToLower(strings.TrimSpace(t))
		t = kbSlugSanitizeRe.ReplaceAllString(t, "-")
		t = kbMultiDashRe.ReplaceAllString(t, "-")
		t = strings.Trim(t, "-")
		if t == "" || seen[t] || len(out) >= 8 {
			return
		}
		seen[t] = true
		out = append(out, t)
	}
	for _, r := range raw {
		add(r)
	}
	low := strings.ToLower(fallbackText)
	for _, kw := range []string{"bbr", "gro", "gso", "pmtu", "mtu", "mss", "firewall", "route", "gnb", "openwrt", "zip"} {
		if strings.Contains(low, kw) {
			add(kw)
		}
	}
	if len(out) == 0 {
		out = []string{"troubleshooting"}
	}
	return out
}

func makeKBSlug(title string) string {
	low := strings.ToLower(title)
	slug := kbSlugSanitizeRe.ReplaceAllString(low, "-")
	slug = kbMultiDashRe.ReplaceAllString(slug, "-")
	slug = strings.Trim(slug, "-")
	if len(slug) > 40 {
		slug = strings.Trim(slug[:40], "-")
	}
	if slug == "" {
		sum := sha256.Sum256([]byte(title))
		slug = "case-" + hex.EncodeToString(sum[:4])
	}
	return slug
}

func renderKBContributionMarkdown(
	title, dateStr, env, symptom string,
	checks []string,
	rootCause, solution string,
	tuning []string,
	verify string,
	tags, related []string,
) string {
	var b strings.Builder
	b.WriteString("---\n")
	b.WriteString("title: " + title + "\n")
	b.WriteString("updated_at: " + dateStr + "\n")
	b.WriteString("security_class: public\n")
	b.WriteString("tags: [" + strings.Join(tags, ", ") + "]\n")
	b.WriteString("---\n\n")
	b.WriteString("# " + title + "\n\n")
	if env != "" {
		b.WriteString("## 环境\n" + env + "\n\n")
	}
	b.WriteString("## 现象\n" + symptom + "\n\n")
	if len(checks) > 0 {
		b.WriteString("## 取证过程\n")
		for i, c := range checks {
			b.WriteString(fmt.Sprintf("%d. %s\n", i+1, c))
		}
		b.WriteString("\n")
	}
	b.WriteString("## 根因\n" + rootCause + "\n\n")
	b.WriteString("## 解决方案\n" + solution + "\n\n")
	if len(tuning) > 0 {
		b.WriteString("## 执行的调优动作\n")
		for _, t := range tuning {
			b.WriteString("- `" + t + "`\n")
		}
		b.WriteString("\n")
	}
	if verify != "" {
		b.WriteString("## 验证结果\n" + verify + "\n\n")
	}
	if len(related) > 0 {
		b.WriteString("## 关联知识库\n")
		for _, r := range related {
			b.WriteString("- " + r + "\n")
		}
		b.WriteString("\n")
	}
	return b.String()
}

// searchLocalKBAndContributions 同时检索本机 tips_kb.json 与已沉淀的 kb_contributions/*.json。
func searchLocalKBAndContributions(localConfDir string, keywords []string, topK int) []kbMatchResult {
	if len(keywords) == 0 || topK <= 0 {
		return nil
	}
	type candidate struct {
		chunk  tipskb.Chunk
		origin string
	}
	var pool []candidate

	if m, err := tipskb.Load(localConfDir); err == nil && m != nil {
		for _, c := range m.Chunks {
			pool = append(pool, candidate{chunk: c, origin: "tips_kb"})
		}
	}
	contribDir := filepath.Join(localConfDir, kbContribSubdir)
	if entries, err := os.ReadDir(contribDir); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			raw, rerr := os.ReadFile(filepath.Join(contribDir, e.Name()))
			if rerr != nil {
				continue
			}
			var c tipskb.Chunk
			if json.Unmarshal(raw, &c) == nil && c.ID != "" && c.Body != "" {
				pool = append(pool, candidate{chunk: c, origin: "contributed_kb"})
			}
		}
	}

	var hits []kbMatchResult
	for _, cand := range pool {
		hay := strings.ToLower(cand.chunk.Title + "\n" + strings.Join(cand.chunk.Tags, " ") + "\n" + cand.chunk.Body)
		score := 0
		for _, kw := range keywords {
			if strings.Contains(hay, kw) {
				score++
			}
		}
		if score == 0 {
			continue
		}
		hits = append(hits, kbMatchResult{
			ID:      cand.chunk.ID,
			Title:   cand.chunk.Title,
			Source:  cand.chunk.Source.File,
			Tags:    cand.chunk.Tags,
			Snippet: truncateOutput(cand.chunk.Body, 280),
			Origin:  cand.origin,
			Score:   score,
		})
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		return hits[i].ID < hits[j].ID
	})
	if len(hits) > topK {
		hits = hits[:topK]
	}
	return hits
}
