package localapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	defaultRemoteHealthAPIPort    = 8096
	defaultRemoteHealthLogLines   = 30
	maxRemoteHealthLogLines       = 100
	defaultRemoteHealthTimeoutSec = 10
	maxRemoteHealthTimeoutSec     = 30
	maxRemoteHealthBodyBytes      = 64 * 1024
)

// remoteHealthHTTPDo 用于发起远端健康 API 请求的钩子，单测可注入替身。
var remoteHealthHTTPDo = func(req *http.Request, timeout time.Duration) (*http.Response, error) {
	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return client.Do(req)
}

var orbTargetPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func mcpRemoteHealthToolDefinitions() []mcpToolDef {
	return []mcpToolDef{
		{
			Name:        "remote_check_health",
			Description: "只读检查远程 MyNet 节点健康状态。支持 API 直连（传 api_url，或传 node_name/node_id 自动从设备列表解析隧道虚拟 IP）与 SSH/OrbStack 免密诊断（检查进程、服务、隧道网卡、远端本机 API 与最近错误日志摘要）；mode=auto 时优先走 API，不可达且提供 SSH 目标时自动回退 SSH。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"mode": map[string]any{
						"type":        "string",
						"enum":        []string{"auto", "api", "ssh"},
						"description": "检查模式：auto（默认，有 API 信息先走 API，不可达时回退 SSH）、api（仅 API 探活）、ssh（仅 SSH/OrbStack 诊断）",
					},
					"api_url": map[string]any{
						"type":        "string",
						"description": "可选：远端节点 API 地址（如 10.1.0.2:8096 或带协议前缀的 HTTP/HTTPS 地址）",
					},
					"api_port": map[string]any{
						"type":        "integer",
						"description": "可选：按 node_name/node_id 自动解析隧道 IP 时使用的 API 端口（默认 8096）",
					},
					"api_token": map[string]any{
						"type":        "string",
						"description": "可选：远端 API Bearer Token（仅用于请求头，返回结果自动脱敏）",
					},
					"node_name": map[string]any{
						"type":        "string",
						"description": "可选：组网节点名称（自动从设备列表解析隧道虚拟 IP 用于 API 探活）",
					},
					"node_id": map[string]any{
						"type":        "string",
						"description": "可选：组网节点 ID（自动从设备列表解析隧道虚拟 IP 用于 API 探活）",
					},
					"transport": map[string]any{
						"type":        "string",
						"enum":        []string{"ssh", "orb"},
						"description": "SSH 诊断连接方式：ssh（默认）或 orb（本机 OrbStack 虚拟机）",
					},
					"target": map[string]any{
						"type":        "string",
						"description": "可选：SSH 目标（user@host，如 root@192.168.1.10）或 OrbStack 虚拟机名",
					},
					"port": map[string]any{
						"type":        "integer",
						"description": "可选：SSH 端口（默认 22）",
					},
					"local_user": map[string]any{
						"type":        "string",
						"description": "可选：本机执行 ssh/orb 的非特权用户名",
					},
					"log_lines": map[string]any{
						"type":        "integer",
						"description": "可选：SSH 检查附带的最近错误日志行数（默认 30，范围 0..100）",
					},
					"timeout_sec": map[string]any{
						"type":        "integer",
						"description": "可选：单通道超时秒数（默认 10，范围 3..30）",
					},
				},
				"required": []string{},
			},
		},
	}
}

func (s *Server) executeMCPRemoteHealthTool(name string, args map[string]any) (any, bool, bool) {
	if name != "remote_check_health" {
		return nil, false, false
	}
	out, isErr := s.mcpRemoteCheckHealth(args)
	return out, isErr, true
}

func (s *Server) mcpRemoteCheckHealth(args map[string]any) (any, bool) {
	mode := strings.ToLower(strings.TrimSpace(strArg(args, "mode")))
	if mode == "" {
		mode = "auto"
	}
	if mode != "auto" && mode != "api" && mode != "ssh" {
		return map[string]any{"error": "mode 仅支持 auto、api 或 ssh"}, true
	}

	apiURLRaw := strings.TrimSpace(strArg(args, "api_url"))
	apiToken := strings.TrimSpace(strArg(args, "api_token"))
	nodeName := strings.TrimSpace(strArg(args, "node_name"))
	nodeID := strings.TrimSpace(strArg(args, "node_id"))
	transport := strings.ToLower(strings.TrimSpace(strArg(args, "transport")))
	if transport == "" {
		transport = "ssh"
	}
	target := strings.TrimSpace(strArg(args, "target"))
	localUser := strings.TrimSpace(strArg(args, "local_user"))

	apiPort := intArg(args, "api_port", defaultRemoteHealthAPIPort)
	if apiPort <= 0 || apiPort > 65535 {
		return map[string]any{"error": "api_port 必须在 1..65535 之间"}, true
	}
	sshPort := intArg(args, "port", 22)
	if sshPort <= 0 || sshPort > 65535 {
		return map[string]any{"error": "port 必须在 1..65535 之间"}, true
	}
	logLines := intArg(args, "log_lines", defaultRemoteHealthLogLines)
	if logLines < 0 {
		logLines = 0
	}
	if logLines > maxRemoteHealthLogLines {
		logLines = maxRemoteHealthLogLines
	}
	timeoutSec := intArg(args, "timeout_sec", defaultRemoteHealthTimeoutSec)
	if timeoutSec < 3 {
		timeoutSec = 3
	}
	if timeoutSec > maxRemoteHealthTimeoutSec {
		timeoutSec = maxRemoteHealthTimeoutSec
	}
	timeout := time.Duration(timeoutSec) * time.Second

	if mode != "ssh" && apiURLRaw == "" && nodeID == "" && nodeName != "" {
		_, choice := chooseDevice(s.discoverAuditCandidates(), netArgs{"destination_name": nodeName}, "destination")
		if choice != nil && choice["needs_input"] == true {
			choice["questions"].([]netArgs)[0]["field"] = "node_id"
			return choice, false
		}
	}
	// 无任何目标参数时返回交互式表单，方便 BYO 小助手直接弹出填写卡片。
	if apiURLRaw == "" && nodeName == "" && nodeID == "" && target == "" {
		return map[string]any{
			"needs_input": true,
			"message":     "请提供要检查的远程节点信息（填写节点名/API 地址或 SSH 目标至少一项）。",
			"questions": []remoteDeployQuestion{
				{
					Field:     "mode",
					Prompt:    "检查方式",
					InputType: "select",
					Required:  true,
					Default:   mode,
					Options: []remoteDeployOption{
						{Value: "auto", Label: "自动（优先 API，不通回退 SSH）"},
						{Value: "api", Label: "仅 API 探活"},
						{Value: "ssh", Label: "仅 SSH 诊断"},
					},
				},
				{
					Field:          "node_name",
					Prompt:         "节点名称（可选，自动查隧道 IP）",
					InputType:      "text",
					ValidationHint: "例如：office-gw",
				},
				{
					Field:          "api_url",
					Prompt:         "远端 API 地址（可选）",
					InputType:      "text",
					ValidationHint: "例如：10.1.0.2:8096",
				},
				{
					Field:          "target",
					Prompt:         "SSH 地址（可选，如 root@192.168.1.10）",
					InputType:      "text",
					ValidationHint: "user@host",
				},
			},
		}, false
	}

	if transport != "ssh" && transport != "orb" {
		return map[string]any{"error": "transport 仅支持 ssh 或 orb"}, true
	}
	if target != "" {
		if transport == "ssh" {
			if err := validateSSHTarget(target); err != nil {
				return map[string]any{"error": fmt.Sprintf("SSH 目标格式不合法：%v", err)}, true
			}
		} else if !orbTargetPattern.MatchString(target) {
			return map[string]any{"error": "OrbStack 虚拟机名格式不合法"}, true
		}
	}

	// 解析 API 地址（显式 api_url 优先，否则按 node_id/node_name 查隧道虚拟 IP）。
	resolvedAPIURL := ""
	resolvedNode := map[string]any(nil)
	resolveErr := ""
	if mode == "api" || mode == "auto" {
		if apiURLRaw != "" {
			normalized, err := normalizeRemoteHealthAPIURL(apiURLRaw)
			if err != nil {
				return map[string]any{"error": err.Error()}, true
			}
			resolvedAPIURL = normalized
		} else if nodeID != "" || nodeName != "" {
			u, info, err := s.resolveRemoteNodeAPIURL(nodeID, nodeName, apiPort)
			if err != nil {
				resolveErr = err.Error()
			} else {
				resolvedAPIURL = u
				resolvedNode = info
			}
		}
	}

	if mode == "api" && resolvedAPIURL == "" {
		msg := resolveErr
		if msg == "" {
			msg = "API 模式需要提供 api_url，或提供可解析隧道 IP 的 node_name / node_id"
		}
		return map[string]any{"error": msg}, true
	}
	if mode == "ssh" && target == "" {
		return map[string]any{"error": "SSH 模式必须提供 target（如 root@192.168.1.10 或 OrbStack 虚拟机名）"}, true
	}

	resp := map[string]any{
		"mode":          mode,
		"api_reachable": false,
		"ssh_reachable": false,
		"checked_at":    time.Now().UTC().Format(time.RFC3339),
	}
	if resolvedNode != nil {
		resp["resolved_node"] = resolvedNode
	}
	if resolvedAPIURL != "" {
		resp["api_url"] = resolvedAPIURL
	}
	if resolveErr != "" {
		resp["node_resolve_error"] = resolveErr
	}

	var apiRes *remoteAPIHealthResult
	var sshRes *remoteSSHHealthResult

	// 1) API 探测
	if (mode == "api" || mode == "auto") && resolvedAPIURL != "" {
		apiRes = probeRemoteHealthAPI(context.Background(), resolvedAPIURL, apiToken, timeout)
		resp["api_reachable"] = apiRes.Reachable
		resp["api"] = apiRes.toMap()
	}

	// 2) SSH 探测：mode=ssh 时直接跑；mode=auto 时若没有 API 或 API 不可达且有 target，自动回退 SSH。
	shouldRunSSH := false
	fallbackReason := ""
	if mode == "ssh" {
		shouldRunSSH = true
	} else if mode == "auto" && target != "" {
		if apiRes == nil {
			shouldRunSSH = true
			if resolveErr != "" {
				fallbackReason = "节点 API 地址解析失败，已回退 SSH 诊断"
			}
		} else if !apiRes.Reachable {
			shouldRunSSH = true
			fallbackReason = "远端 API 不可达，已自动回退 SSH 诊断"
		}
	}

	if shouldRunSSH {
		if fallbackReason != "" {
			resp["fallback_reason"] = fallbackReason
		}
		sshRes = probeRemoteHealthSSH(context.Background(), transport, target, sshPort, localUser, logLines, timeout)
		resp["ssh_reachable"] = sshRes.Reachable
		resp["ssh"] = sshRes.toMap()
		if !sshRes.Reachable && transport == "ssh" && sshRes.SetupGuide != nil {
			resp["ssh_setup_guide"] = sshRes.SetupGuide
		}
	}

	// 3) 汇总总体状态、实际通道与诊断建议
	overall, channelUsed, summary, hints := summarizeRemoteHealth(apiRes, sshRes, resolveErr)
	resp["overall_status"] = overall
	resp["channel_used"] = channelUsed
	resp["summary"] = summary
	if len(hints) > 0 {
		resp["hints"] = hints
	}

	return resp, false
}

func strArg(args map[string]any, key string) string {
	v, _ := args[key].(string)
	return v
}

func intArg(args map[string]any, key string, def int) int {
	raw, ok := args[key]
	if !ok || raw == nil {
		return def
	}
	switch v := raw.(type) {
	case float64:
		return int(v)
	case int:
		return v
	case int64:
		return int(v)
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return int(n)
		}
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n
		}
	}
	return def
}

func normalizeRemoteHealthAPIURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("api_url 不能为空")
	}
	if !strings.Contains(raw, "://") {
		raw = "http" + "://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("api_url 格式无效：%w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("api_url 仅支持 http 或 https 协议")
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("api_url 缺少主机地址")
	}
	if u.User != nil {
		return "", fmt.Errorf("api_url 不允许内嵌用户名密码，请使用 api_token 参数")
	}
	return strings.TrimRight(scheme+"://"+u.Host, "/"), nil
}

// resolveRemoteNodeAPIURL 根据 node_id 或 node_name 从本机设备缓存或云端节点列表解析隧道虚拟 IP。
func (s *Server) resolveRemoteNodeAPIURL(nodeID, nodeName string, apiPort int) (string, map[string]any, error) {
	wantID := strings.TrimSpace(nodeID)
	wantName := strings.ToLower(strings.TrimSpace(nodeName))

	// 1) 优先查本机 /api/v1/node-status（peers）+ /api/v1/peers/names（无网络开销）
	peerNames := map[string]string{}
	if rawNames, err := s.callLocalJSON(http.MethodGet, "/api/v1/peers/names", nil); err == nil {
		if m, ok := rawNames.(map[string]any); ok {
			if nm, ok := m["names"].(map[string]any); ok {
				for k, v := range nm {
					if sVal, ok := v.(string); ok {
						peerNames[strings.TrimSpace(k)] = strings.TrimSpace(sVal)
					}
				}
			} else {
				for k, v := range m {
					if sVal, ok := v.(string); ok {
						peerNames[strings.TrimSpace(k)] = strings.TrimSpace(sVal)
					}
				}
			}
		}
	}

	if rawStatus, err := s.callLocalJSON(http.MethodGet, "/api/v1/node-status", nil); err == nil {
		if m, ok := rawStatus.(map[string]any); ok {
			for _, listKey := range []string{"peers", "nodes"} {
				if rows, ok := m[listKey].([]any); ok {
					if ip, info, found := matchNodeRow(rows, wantID, wantName, peerNames); found {
						return fmt.Sprintf("%s://%s:%d", "http", formatHostForURL(ip), apiPort), info, nil
					}
				}
			}
		}
	}

	// 2) 回退云端节点列表（已登录时可用）
	if out, isErr := s.mcpNodeList(); !isErr {
		if m, ok := out.(map[string]any); ok {
			if rows, ok := m["nodes"].([]map[string]any); ok {
				values := make([]any, len(rows))
				for i, row := range rows {
					values[i] = row
				}
				m["nodes"] = values
			}
			if rows, ok := m["nodes"].([]any); ok {
				if ip, info, found := matchNodeRow(rows, wantID, wantName, peerNames); found {
					return fmt.Sprintf("%s://%s:%d", "http", formatHostForURL(ip), apiPort), info, nil
				}
			}
		}
	}

	label := nodeName
	if label == "" {
		label = nodeID
	}
	return "", nil, fmt.Errorf("未在组网设备列表中找到节点 %q 的隧道虚拟 IP，请确认节点名/ID 或直接传 api_url / target", label)
}

func matchNodeRow(rows []any, wantID, wantName string, peerNames map[string]string) (string, map[string]any, bool) {
	for _, item := range rows {
		row, ok := item.(map[string]any)
		if !ok {
			continue
		}
		id := firstStringField(row, "node_id", "id", "peer_id")
		name := firstStringField(row, "name", "node_name", "hostname", "alias")
		if name == "" && id != "" {
			name = peerNames[id]
		}
		matched := false
		if wantID != "" && id == wantID {
			matched = true
		}
		if wantID == "" && wantName != "" && strings.ToLower(name) == wantName {
			matched = true
		}
		if !matched {
			continue
		}
		ip := extractNodeIP(row)
		if ip == "" {
			continue
		}
		info := map[string]any{
			"node_id":    id,
			"node_name":  name,
			"virtual_ip": ip,
		}
		return ip, info, true
	}
	return "", nil, false
}

func firstStringField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		raw, ok := m[k]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case string:
			if s := strings.TrimSpace(v); s != "" {
				return s
			}
		case float64:
			return strconv.FormatInt(int64(v), 10)
		case int:
			return strconv.Itoa(v)
		case int64:
			return strconv.FormatInt(v, 10)
		}
	}
	return ""
}

func extractNodeIP(m map[string]any) string {
	for _, k := range []string{"virtual_ip", "overlay_ip", "overlay", "vip", "vpn_ip", "tunnel_ip", "ip"} {
		raw := firstStringField(m, k)
		if raw == "" {
			continue
		}
		candidate := strings.TrimSpace(strings.Split(raw, "/")[0])
		if net.ParseIP(candidate) != nil {
			return candidate
		}
	}
	return ""
}

func formatHostForURL(ip string) string {
	if strings.Contains(ip, ":") && !strings.HasPrefix(ip, "[") {
		return "[" + ip + "]"
	}
	return ip
}

type remoteAPIHealthResult struct {
	URL        string
	Reachable  bool
	HTTPStatus int
	LatencyMS  int64
	StatusData map[string]any
	NodeData   map[string]any
	Error      string
}

func (r *remoteAPIHealthResult) toMap() map[string]any {
	m := map[string]any{
		"url":        r.URL,
		"reachable":  r.Reachable,
		"latency_ms": r.LatencyMS,
	}
	if r.HTTPStatus > 0 {
		m["http_status"] = r.HTTPStatus
	}
	if r.StatusData != nil {
		m["status"] = r.StatusData
	}
	if r.NodeData != nil {
		m["node_status"] = r.NodeData
	}
	if r.Error != "" {
		m["error"] = r.Error
	}
	return m
}

func probeRemoteHealthAPI(ctx context.Context, baseURL, token string, timeout time.Duration) *remoteAPIHealthResult {
	res := &remoteAPIHealthResult{URL: baseURL}
	start := time.Now()
	statusCode, statusBody, err := doRemoteHealthGET(ctx, baseURL+"/api/v1/status", token, timeout)
	res.LatencyMS = time.Since(start).Milliseconds()
	res.HTTPStatus = statusCode
	if err != nil {
		res.Error = sanitizeTokenFromOutput(redactSecretsString(err.Error()), token)
		return res
	}
	if statusCode >= 400 {
		res.Error = fmt.Sprintf("远端 /api/v1/status 返回 HTTP %d", statusCode)
		return res
	}
	res.Reachable = true
	res.StatusData = parseRedactedJSONMap(statusBody, token)

	// 顺带只读探测 /api/v1/node-status（非强依赖，超时或 404 不影响主可达性判定）
	nodeTimeout := timeout / 2
	if nodeTimeout < 2*time.Second {
		nodeTimeout = 2 * time.Second
	}
	if nCode, nBody, nErr := doRemoteHealthGET(ctx, baseURL+"/api/v1/node-status", token, nodeTimeout); nErr == nil && nCode < 400 {
		res.NodeData = parseRedactedJSONMap(nBody, token)
	}
	return res
}

func doRemoteHealthGET(ctx context.Context, endpoint, token string, timeout time.Duration) (int, []byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := remoteHealthHTTPDo(req, timeout)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRemoteHealthBodyBytes))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, body, nil
}

func parseRedactedJSONMap(raw []byte, token string) map[string]any {
	cleaned := sanitizeTokenFromOutput(redactSecretsString(string(raw)), token)
	var m map[string]any
	if err := json.Unmarshal([]byte(cleaned), &m); err != nil {
		return map[string]any{"raw": truncateOutput(cleaned, 1024)}
	}
	// 解包标准 {success, data} 信封
	if data, ok := m["data"].(map[string]any); ok {
		return data
	}
	return m
}

type remoteSSHHealthResult struct {
	Transport    string
	Target       string
	Port         int
	Reachable    bool
	LatencyMS    int64
	Facts        map[string]string
	LocalAPIHTTP string
	RecentLogs   []string
	Error        string
	SetupGuide   map[string]any
}

func (r *remoteSSHHealthResult) toMap() map[string]any {
	m := map[string]any{
		"transport":  r.Transport,
		"target":     r.Target,
		"reachable":  r.Reachable,
		"latency_ms": r.LatencyMS,
	}
	if r.Transport == "ssh" {
		m["port"] = r.Port
	}
	if len(r.Facts) > 0 {
		m["facts"] = r.Facts
	}
	if r.LocalAPIHTTP != "" {
		m["remote_local_api"] = r.LocalAPIHTTP
	}
	if len(r.RecentLogs) > 0 {
		m["recent_error_logs"] = r.RecentLogs
	}
	if r.Error != "" {
		m["error"] = r.Error
	}
	return m
}

func buildRemoteHealthSSHScript(logLines int) string {
	localProbeURL := "http" + "://" + DefaultListen + "/api/v1/status"
	var b strings.Builder
	b.WriteString("set +e\n")
	b.WriteString("echo \"hostname=$(hostname 2>/dev/null || uname -n)\"\n")
	b.WriteString("echo \"os=$(uname -s 2>/dev/null)\"\n")
	b.WriteString("echo \"arch=$(uname -m 2>/dev/null)\"\n")
	b.WriteString("if [ -f /etc/openwrt_release ]; then echo \"distro=openwrt\"; elif [ -f /etc/os-release ]; then echo \"distro=$(grep '^ID=' /etc/os-release | head -n1 | cut -d= -f2 | tr -d '\"')\"; else echo \"distro=unknown\"; fi\n")
	b.WriteString("MYNET_BIN=$(command -v mynet 2>/dev/null || ls /usr/sbin/mynet /usr/local/bin/mynet /usr/bin/mynet /opt/mynet/bin/mynet 2>/dev/null | head -n1)\n")
	b.WriteString("echo \"mynet_bin=${MYNET_BIN:-missing}\"\n")
	b.WriteString("if [ -n \"$MYNET_BIN\" ]; then echo \"mynet_version=$(\"$MYNET_BIN\" version 2>/dev/null | head -n1 | tr '\\r\\n' ' ')\"; fi\n")
	b.WriteString("if pgrep -x mynetd >/dev/null 2>&1 || ps 2>/dev/null | grep -E '[m]ynetd' >/dev/null 2>&1; then echo \"mynetd_running=true\"; else echo \"mynetd_running=false\"; fi\n")
	b.WriteString("if pgrep -x gnb >/dev/null 2>&1 || ps 2>/dev/null | grep -E '[g]nb ' >/dev/null 2>&1; then echo \"gnb_running=true\"; else echo \"gnb_running=false\"; fi\n")
	b.WriteString("if command -v systemctl >/dev/null 2>&1; then echo \"service_state=$(systemctl is-active mynetd 2>/dev/null || true)\"; elif [ -x /etc/init.d/mynet ]; then echo \"service_state=$(/etc/init.d/mynet running >/dev/null 2>&1 && echo active || echo inactive)\"; else echo \"service_state=unknown\"; fi\n")
	b.WriteString("TUN_LINE=\"\"\n")
	b.WriteString("if command -v ip >/dev/null 2>&1; then TUN_LINE=$(ip -brief addr 2>/dev/null | grep -E 'gnb|tun|wg' | head -n1 | tr '\\r\\n' ' '); elif command -v ifconfig >/dev/null 2>&1; then TUN_LINE=$(ifconfig 2>/dev/null | grep -E '^(gnb|utun|tun)' | head -n1 | tr '\\r\\n' ' '); fi\n")
	b.WriteString("echo \"tunnel_iface=${TUN_LINE:-none}\"\n")
	b.WriteString("API_PROBE=\"unavailable\"\n")
	b.WriteString(fmt.Sprintf(
		"if command -v curl >/dev/null 2>&1; then API_PROBE=$(curl -sS -m 3 -o /dev/null -w 'HTTP %%{http_code}' %s 2>/dev/null || echo 'unreachable'); elif command -v wget >/dev/null 2>&1; then wget -q -T 3 -O /dev/null %s 2>/dev/null && API_PROBE='HTTP 200' || API_PROBE='unreachable'; fi\n",
		localProbeURL, localProbeURL,
	))
	b.WriteString("echo \"remote_local_api=${API_PROBE}\"\n")
	if logLines > 0 {
		b.WriteString("echo \"===LOGS_BEGIN===\"\n")
		b.WriteString(fmt.Sprintf(
			"if command -v journalctl >/dev/null 2>&1; then journalctl -u mynetd -n %d --no-pager 2>/dev/null | grep -iE 'err|warn|fail|panic|fatal' | tail -n %d; "+
				"elif [ -f /var/log/mynet/mynetd.log ]; then grep -iE 'err|warn|fail|panic|fatal' /var/log/mynet/mynetd.log 2>/dev/null | tail -n %d; "+
				"elif command -v logread >/dev/null 2>&1; then logread 2>/dev/null | grep -iE 'mynet|gnb' | grep -iE 'err|warn|fail' | tail -n %d; fi\n",
			logLines*3, logLines, logLines, logLines,
		))
		b.WriteString("echo \"===LOGS_END===\"\n")
	}
	return b.String()
}

func probeRemoteHealthSSH(ctx context.Context, transport, target string, port int, localUser string, logLines int, timeout time.Duration) *remoteSSHHealthResult {
	res := &remoteSSHHealthResult{
		Transport: transport,
		Target:    target,
		Port:      port,
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	execFn := runRemoteShell
	if mcpRemoteExecOverride != nil {
		execFn = mcpRemoteExecOverride
	}
	start := time.Now()
	out, err := execFn(runCtx, transport, target, port, localUser, "", buildRemoteHealthSSHScript(logLines))
	res.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = redactSecretsString(truncateOutput(err.Error(), 600))
		if transport == "ssh" {
			res.SetupGuide = buildSSHKeySetupGuide(target, port, false, err)
		}
		return res
	}
	res.Reachable = true
	facts, logs := parseRemoteHealthSSHOutput(out, logLines)
	res.Facts = facts
	res.LocalAPIHTTP = facts["remote_local_api"]
	delete(res.Facts, "remote_local_api")
	res.RecentLogs = logs
	return res
}

func parseRemoteHealthSSHOutput(raw string, maxLogs int) (map[string]string, []string) {
	redacted := redactSecretsString(raw)
	headerPart := redacted
	var logs []string
	if idx := strings.Index(redacted, "===LOGS_BEGIN==="); idx >= 0 {
		headerPart = redacted[:idx]
		rest := redacted[idx+len("===LOGS_BEGIN==="):]
		if endIdx := strings.Index(rest, "===LOGS_END==="); endIdx >= 0 {
			rest = rest[:endIdx]
		}
		for _, line := range nonEmptyLines(rest) {
			logs = append(logs, truncateOutput(line, 300))
			if maxLogs > 0 && len(logs) >= maxLogs {
				break
			}
		}
	}
	facts := parseKeyValueLines(headerPart)
	return facts, logs
}

func summarizeRemoteHealth(apiRes *remoteAPIHealthResult, sshRes *remoteSSHHealthResult, resolveErr string) (overall, channelUsed, summary string, hints []string) {
	if apiRes != nil && apiRes.Reachable {
		channelUsed = "api"
		if apiRes.NodeData != nil {
			if st, ok := apiRes.NodeData["status"].(string); ok {
				sLow := strings.ToLower(strings.TrimSpace(st))
				if sLow == "failed" || sLow == "stopped" || sLow == "degraded" {
					overall = "degraded"
					summary = fmt.Sprintf("远端 API 可达（%dms），但节点运行态为 %s", apiRes.LatencyMS, st)
					hints = append(hints, "建议补充 target 走 SSH 查看远端服务与错误日志")
					return overall, channelUsed, summary, hints
				}
			}
		}
		overall = "healthy"
		summary = fmt.Sprintf("远端 API 探活正常（HTTP %d，耗时 %dms）", apiRes.HTTPStatus, apiRes.LatencyMS)
		return overall, channelUsed, summary, hints
	}

	if sshRes != nil && sshRes.Reachable {
		channelUsed = "ssh"
		mynetdUp := sshRes.Facts["mynetd_running"] == "true"
		gnbUp := sshRes.Facts["gnb_running"] == "true"
		localAPIUp := strings.HasPrefix(sshRes.LocalAPIHTTP, "HTTP 2")
		if mynetdUp && gnbUp && localAPIUp {
			if apiRes != nil && !apiRes.Reachable {
				overall = "degraded"
				summary = "远端本机 mynetd/gnb 均在运行，但跨网 API 不可达"
				hints = append(hints, "请检查两节点间 GNB 隧道连通性，或确认远端 mynetd 监听地址与防火墙策略")
			} else {
				overall = "healthy"
				summary = fmt.Sprintf("SSH 诊断正常：mynetd、gnb 与远端本机 API 均在线（耗时 %dms）", sshRes.LatencyMS)
			}
		} else {
			overall = "degraded"
			var missing []string
			if !mynetdUp {
				missing = append(missing, "mynetd 未运行")
			}
			if !gnbUp {
				missing = append(missing, "gnb 隧道未运行")
			}
			if !localAPIUp {
				missing = append(missing, "远端本机 API 未响应("+sshRes.LocalAPIHTTP+")")
			}
			summary = "SSH 可达，但节点异常：" + strings.Join(missing, "、")
			if sshRes.Facts["mynet_bin"] == "missing" {
				hints = append(hints, "远端未检测到 mynet 二进制，可先执行远程安装")
			} else {
				hints = append(hints, "建议结合 recent_error_logs 排查后在远端执行 mynet check 或重启服务")
			}
		}
		return overall, channelUsed, summary, hints
	}

	overall = "unreachable"
	channelUsed = "none"
	if apiRes != nil && sshRes != nil {
		summary = "远端 API 与 SSH 均不可达"
		hints = append(hints, "请检查目标主机网络连通性、SSH 端口/密钥配置及节点是否开机")
	} else if apiRes != nil {
		summary = fmt.Sprintf("远端 API 不可达：%s", apiRes.Error)
		hints = append(hints, "可补充 SSH 目标（target）做进一步只读诊断")
	} else if sshRes != nil {
		summary = fmt.Sprintf("SSH 连接失败：%s", sshRes.Error)
		hints = append(hints, "请按 ssh_setup_guide 配置免密密钥或检查目标地址与端口")
	} else {
		summary = resolveErr
	}
	return overall, channelUsed, summary, hints
}
