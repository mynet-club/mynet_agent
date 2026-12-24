package localapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/shared/utils"
)

type mcpCredential struct {
	UserID            string `json:"user_id"`
	UserEmail         string `json:"user_email"`
	Token             string `json:"token"`
	RefreshToken      string `json:"refresh_token"`
	DeviceFingerprint string `json:"device_fingerprint,omitempty"`
	TenantID          string `json:"tenant_id,omitempty"`
	CreatedAt         string `json:"created_at,omitempty"`
	AuthExpiresAt     string `json:"auth_token_expires_at,omitempty"`
	RefreshExpiresAt  string `json:"refresh_token_expires_at,omitempty"`
}

type mcpCredStatus struct {
	Cred             *mcpCredential
	Path             string
	PermissionDenied bool
	NotLoggedIn      bool
	Error            string
}

var (
	re64Hex        = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	reNodeIDDigits = regexp.MustCompile(`^[0-9]{1,20}$`)
	reTokenRedact  = regexp.MustCompile(`\b\d{1,10}\|[A-Za-z0-9]{16,}\b`)
	rePrivKeyPEM   = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)
)

// mcpHomeDir 显式解析 MYNET_HOME（默认 /opt/mynet，禁止猜 cwd/exe）。
func mcpHomeDir() string {
	if h := strings.TrimSpace(os.Getenv("MYNET_HOME")); h != "" {
		return h
	}
	return utils.GetMyNetHome()
}

func readMCPCredential() mcpCredStatus {
	path := filepath.Join(mcpHomeDir(), "conf", "credential.json")
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsPermission(err) {
			return mcpCredStatus{
				Path:             path,
				PermissionDenied: true,
				Error:            fmt.Sprintf("凭证存在但当前用户权限不足，无法读取（%s，需 root/sudo）: %v", path, err),
			}
		}
		if os.IsNotExist(err) {
			return mcpCredStatus{
				Path:        path,
				NotLoggedIn: true,
				Error:       "未登录（无 credential.json）",
			}
		}
		return mcpCredStatus{
			Path:        path,
			NotLoggedIn: true,
			Error:       "读取凭证失败: " + err.Error(),
		}
	}

	var cred mcpCredential
	if err := json.Unmarshal(b, &cred); err != nil {
		return mcpCredStatus{
			Path:        path,
			NotLoggedIn: true,
			Error:       "凭证文件损坏: " + err.Error(),
		}
	}
	if strings.TrimSpace(cred.Token) == "" {
		return mcpCredStatus{
			Path:        path,
			NotLoggedIn: true,
			Error:       "未登录（credential.json 中 token 为空）",
		}
	}
	return mcpCredStatus{Path: path, Cred: &cred}
}

func maskMCPToken(tok string) string {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return ""
	}
	r := []rune(tok)
	if len(r) <= 12 {
		return fmt.Sprintf("%s…（%d 字符）", string(r[:len(r)/2]), len(r))
	}
	return fmt.Sprintf("%s…（%d 字符）", string(r[:12]), len(r))
}

func redactSecretsString(s string) string {
	if s == "" {
		return s
	}
	s = rePrivKeyPEM.ReplaceAllString(s, "[REDACTED_PRIVATE_KEY]")
	s = reTokenRedact.ReplaceAllStringFunc(s, func(m string) string {
		return maskMCPToken(m)
	})
	return s
}

func redactSecretsValue(v any) any {
	switch val := v.(type) {
	case string:
		return redactSecretsString(val)
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = redactSecretsValue(item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			lk := strings.ToLower(k)
			if lk == "token" || lk == "refresh_token" || lk == "private_key" || lk == "auth_token" {
				if str, ok := item.(string); ok && str != "" {
					out[k] = maskMCPToken(str)
					continue
				}
			}
			out[k] = redactSecretsValue(item)
		}
		return out
	default:
		return v
	}
}

func mcpLifecycleToolDefinitions() []mcpToolDef {
	return []mcpToolDef{
		{
			Name:        "auth_status",
			Description: "读取本机当前登录账号态（邮箱、user_id、tenant_id、token 有效期与脱敏预览）；区分「未登录」与「凭证权限不足」。",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "node_list",
			Description: "通过本机 mynetd 中继查询当前账号下的节点列表（node_id、名称、vpn_type、overlay_ip、状态）。",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "node_create",
			Description: "在后端创建新节点记录（POST /api/v1/nodes/quick-create），返回 node_id 供 node_claim 认领到本机。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"node_name":   map[string]any{"type": "string", "description": "新节点名称（至少 3 个字符）"},
					"vpn_type":    map[string]any{"type": "string", "enum": []string{"gnb", "wireguard"}, "description": "VPN 类型（默认 gnb）"},
					"description": map[string]any{"type": "string", "description": "可选节点备注"},
				},
				"required": []string{"node_name"},
			},
		},
		{
			Name:        "node_issue_claim_token",
			Description: "为指定节点签发一次性设备绑定凭证（后端 POST /api/v1/nodes/{id}/claim-token），返回 64 位 hex claim_token 与可直接扫码的 mynet://claim 载荷；凭证 10 分钟内单次有效、用完即焚，不含账号登录态。手机端扫该载荷后在本机生成私钥，只上传公钥完成绑定。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"node_id": map[string]any{"type": "string", "description": "要绑定的节点 ID（纯数字，取自 node_list 的 node_id）"},
				},
				"required": []string{"node_id"},
			},
		},
		{
			Name:        "node_claim",
			Description: "将指定 node_id（或 64 位 hex 引导 token）认领到本机并渲染驱动配置，随后自动执行 mynet check 自检。因会切换本机活动身份、且 token 路径会重建该节点密钥（本机原有私钥将被替换），必须传入 confirm=true 二次确认。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"node_id":  map[string]any{"type": "string", "description": "要认领的节点 ID（与 token 二选一）"},
					"token":    map[string]any{"type": "string", "description": "64 位十六进制一次性引导 Token（免登录认领，与 node_id 二选一）"},
					"vpn_type": map[string]any{"type": "string", "enum": []string{"gnb", "wireguard"}, "description": "可选：指定 VPN 类型"},
					"endpoint": map[string]any{"type": "string", "description": "可选：节点公网入口 host:port"},
					"confirm":  map[string]any{"type": "boolean", "description": "二次确认开关：未传或 false 时仅返回当前身份与切换预览，true 时才执行认领"},
				},
			},
		},
		{
			Name:        "config_use",
			Description: "切换本机活动节点身份（mynet config use online --tenant T [--node ID] 或 local），不删除旧身份文件。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"mode":      map[string]any{"type": "string", "enum": []string{"online", "local"}, "description": "目标模式（默认 online）"},
					"tenant_id": map[string]any{"type": "string", "description": "online 模式必填的租户/网络区 ID"},
					"node_id":   map[string]any{"type": "string", "description": "可选：指定切换到该租户下的具体 node_id"},
				},
			},
		},
	}
}

func (s *Server) executeMCPLifecycleTool(name string, args map[string]any) (any, bool, bool) {
	switch name {
	case "auth_status":
		out, isErr := s.mcpAuthStatus()
		return out, isErr, true
	case "node_list":
		out, isErr := s.mcpNodeList()
		return out, isErr, true
	case "node_create":
		out, isErr := s.mcpNodeCreate(args)
		return out, isErr, true
	case "node_issue_claim_token":
		out, isErr := s.mcpNodeIssueClaimToken(args)
		return out, isErr, true
	case "node_claim":
		out, isErr := s.mcpNodeClaim(args)
		return out, isErr, true
	case "config_use":
		out, isErr := s.mcpConfigUse(args)
		return out, isErr, true
	default:
		return nil, false, false
	}
}

func (s *Server) mcpAuthStatus() (any, bool) {
	st := readMCPCredential()
	if st.PermissionDenied {
		return map[string]any{
			"logged_in":         false,
			"permission_denied": true,
			"credential_path":   st.Path,
			"error":             st.Error,
		}, true
	}
	if st.NotLoggedIn || st.Cred == nil {
		return map[string]any{
			"logged_in":         false,
			"permission_denied": false,
			"credential_path":   st.Path,
			"message":           st.Error,
		}, false
	}
	c := st.Cred
	return map[string]any{
		"logged_in":                true,
		"user_email":               c.UserEmail,
		"user_id":                  c.UserID,
		"tenant_id":                c.TenantID,
		"auth_token_expires_at":    c.AuthExpiresAt,
		"refresh_token_expires_at": c.RefreshExpiresAt,
		"token_preview":            maskMCPToken(c.Token),
		"credential_path":          st.Path,
	}, false
}

func (s *Server) mcpRequireCredential() (*mcpCredential, map[string]any) {
	st := readMCPCredential()
	if st.PermissionDenied {
		return nil, map[string]any{
			"error":             st.Error,
			"permission_denied": true,
			"credential_path":   st.Path,
		}
	}
	if st.NotLoggedIn || st.Cred == nil {
		return nil, map[string]any{
			"error":           "未登录，请先完成账号登录",
			"logged_in":       false,
			"credential_path": st.Path,
		}
	}
	return st.Cred, nil
}

func (s *Server) mcpCloudCall(ctx context.Context, cred *mcpCredential, method, backPath string, payload any) ([]byte, int, error) {
	var bodyBytes []byte
	if payload != nil {
		var err error
		bodyBytes, err = json.Marshal(payload)
		if err != nil {
			return nil, 0, err
		}
	}

	if s.Relay != nil {
		return s.Relay(ctx, method, backPath, bodyBytes)
	}

	gw := firstGateway()
	if gw == "" {
		return nil, 0, fmt.Errorf("网关未配置（无法经本机 mynetd 中继访问云端）")
	}
	target := strings.TrimRight(gw, "/") + "/v1/relay?path=" + url.QueryEscape(backPath)
	var reader io.Reader
	if bodyBytes != nil {
		reader = bytes.NewReader(bodyBytes)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	if bodyBytes != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cred != nil {
		if cred.Token != "" {
			req.Header.Set("Authorization", "Bearer "+cred.Token)
		}
		if cred.TenantID != "" {
			req.Header.Set("X-Tenant-ID", cred.TenantID)
		}
	}
	if fp := s.fingerprint(); fp != "" {
		req.Header.Set("X-Device-Fingerprint", fp)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err == nil && resp.StatusCode == http.StatusUnauthorized && cred != nil && cred.Token != "" && cred.RefreshToken != "" && !strings.Contains(backPath, "/auth/refresh-token") {
		if refreshed, ok := s.refreshLocalCredential(ctx, cred.Token); ok && refreshed != nil && refreshed.Token != "" {
			// Never replay an authenticated request under a replacement account.
			if refreshed.UserID != cred.UserID || refreshed.TenantID != cred.TenantID {
				return raw, resp.StatusCode, nil
			}
			var retryReader io.Reader
			if bodyBytes != nil {
				retryReader = bytes.NewReader(bodyBytes)
			}
			retryReq, rErr := http.NewRequestWithContext(ctx, method, target, retryReader)
			if rErr == nil {
				retryReq.Header.Set("Accept", "application/json")
				if bodyBytes != nil {
					retryReq.Header.Set("Content-Type", "application/json")
				}
				retryReq.Header.Set("Authorization", "Bearer "+refreshed.Token)
				if refreshed.TenantID != "" {
					retryReq.Header.Set("X-Tenant-ID", refreshed.TenantID)
				}
				if fp := s.fingerprint(); fp != "" {
					retryReq.Header.Set("X-Device-Fingerprint", fp)
				}
				if retryResp, dErr := client.Do(retryReq); dErr == nil {
					defer retryResp.Body.Close()
					retryRaw, readErr := io.ReadAll(io.LimitReader(retryResp.Body, 4<<20))
					return retryRaw, retryResp.StatusCode, readErr
				}
			}
		}
	}
	return raw, resp.StatusCode, err
}

// refreshLocalCredential 单飞刷新本机 credential.json 中的 access/refresh token，
// 防止并发 401 同时消费同一个一次性 refresh_token 导致会话被踢。
func (s *Server) refreshLocalCredential(ctx context.Context, failedToken string) (*mcpCredential, bool) {
	s.credRefreshMu.Lock()
	defer s.credRefreshMu.Unlock()

	st := readMCPCredential()
	if st.Cred == nil {
		return nil, false
	}
	// 其他并发请求已经完成刷新并落盘新 token，直接复用即可。
	if st.Cred.Token != "" && st.Cred.Token != failedToken {
		return st.Cred, true
	}
	if st.Cred.RefreshToken == "" {
		return nil, false
	}

	payload, _ := json.Marshal(map[string]string{
		"refresh_token": st.Cred.RefreshToken,
	})
	var raw []byte
	var code int
	var err error
	if s.Relay != nil {
		raw, code, err = s.Relay(ctx, http.MethodPost, "/api/v1/auth/refresh-token", payload)
	} else {
		gw := firstGateway()
		if gw == "" {
			return nil, false
		}
		target := strings.TrimRight(gw, "/") + "/v1/relay?path=" + url.QueryEscape("/api/v1/auth/refresh-token")
		req, rErr := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(payload))
		if rErr != nil {
			return nil, false
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		if fp := s.fingerprint(); fp != "" {
			req.Header.Set("X-Device-Fingerprint", fp)
		}
		if st.Cred.TenantID != "" {
			req.Header.Set("X-Tenant-ID", st.Cred.TenantID)
		}
		resp, dErr := (&http.Client{Timeout: 20 * time.Second}).Do(req)
		if dErr != nil {
			return nil, false
		}
		defer resp.Body.Close()
		code = resp.StatusCode
		raw, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	}
	if err != nil || code < 200 || code >= 300 {
		return nil, false
	}
	var env struct {
		Success bool `json:"success"`
		Data    struct {
			AuthToken          string `json:"auth_token"`
			RefreshToken       string `json:"refresh_token"`
			AuthTokenExpiresIn int    `json:"auth_token_expires_in"`
			RefreshExpiresIn   int    `json:"refresh_token_expires_in"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &env) != nil || !env.Success || env.Data.AuthToken == "" {
		return nil, false
	}

	nextRefresh := env.Data.RefreshToken
	if nextRefresh == "" {
		nextRefresh = st.Cred.RefreshToken
	}
	nextAuthExp := st.Cred.AuthExpiresAt
	if env.Data.AuthTokenExpiresIn > 0 {
		nextAuthExp = expiryFromSecs(env.Data.AuthTokenExpiresIn)
	}
	nextRefExp := st.Cred.RefreshExpiresAt
	if env.Data.RefreshExpiresIn > 0 {
		nextRefExp = expiryFromSecs(env.Data.RefreshExpiresIn)
	}
	updated := &mcpCredential{
		UserID:            st.Cred.UserID,
		UserEmail:         st.Cred.UserEmail,
		Token:             env.Data.AuthToken,
		RefreshToken:      nextRefresh,
		TenantID:          st.Cred.TenantID,
		DeviceFingerprint: s.fingerprint(),
		AuthExpiresAt:     nextAuthExp,
		RefreshExpiresAt:  nextRefExp,
	}
	if s.SaveLoginSession != nil {
		_ = s.SaveLoginSession(LoginSession{
			UserID:            updated.UserID,
			UserEmail:         updated.UserEmail,
			Token:             updated.Token,
			RefreshToken:      updated.RefreshToken,
			TenantID:          updated.TenantID,
			MachineID:         s.machineID(),
			DeviceFingerprint: updated.DeviceFingerprint,
			AuthExpiresAt:     updated.AuthExpiresAt,
			RefreshExpiresAt:  updated.RefreshExpiresAt,
			CreatedAt:         time.Now().UTC().Format(time.RFC3339),
		})
	}
	return updated, true
}

func (s *Server) mcpNodeList() (any, bool) {
	cred, errObj := s.mcpRequireCredential()
	if errObj != nil {
		return errObj, true
	}

	raw, code, err := s.mcpCloudCall(context.Background(), cred, http.MethodGet, "/api/v1/nodes", nil)
	if err != nil {
		return map[string]any{"error": redactSecretsString(err.Error())}, true
	}
	var env struct {
		Success bool            `json:"success"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || code >= 400 || !env.Success {
		msg := env.Message
		if msg == "" {
			msg = fmt.Sprintf("查询节点失败（HTTP %d）", code)
		}
		return map[string]any{"error": redactSecretsString(msg), "http_status": code}, true
	}

	var dataObj map[string]any
	_ = json.Unmarshal(env.Data, &dataObj)
	var rows []any
	if nodesMap, ok := dataObj["nodes"].(map[string]any); ok {
		rows, _ = nodesMap["data"].([]any)
	}
	if rows == nil {
		rows, _ = dataObj["data"].([]any)
	}
	if rows == nil {
		_ = json.Unmarshal(env.Data, &rows)
	}

	outNodes := make([]map[string]any, 0, len(rows))
	for _, it := range rows {
		m, _ := it.(map[string]any)
		if m == nil {
			continue
		}
		statusVal := m["node_status"]
		if statusVal == nil {
			statusVal = m["status"]
		}
		row := map[string]any{
			"node_id":    anyToString(m["node_id"]),
			"node_name":  anyToString(m["node_name"]),
			"vpn_type":   joinAnySlice(m["vpn_type"]),
			"overlay_ip": nodeIPLongToStr(m["node_ip"]),
			"status":     statusVal,
		}
		if label := firstStringField(m, "network_name", "network_id", "group_name"); label != "" {
			row["network_name"] = label
		}
		if v := anyToString(m["agent_version"]); v != "" {
			row["agent_version"] = v
		}
		if v := anyToString(m["last_seen"]); v != "" {
			row["last_seen"] = v
		} else if v := anyToString(m["last_heartbeat_at"]); v != "" {
			row["last_seen"] = v
		}
		outNodes = append(outNodes, row)
	}
	return map[string]any{"count": len(outNodes), "nodes": outNodes}, false
}

func (s *Server) mcpNodeCreate(args map[string]any) (any, bool) {
	cred, errObj := s.mcpRequireCredential()
	if errObj != nil {
		return errObj, true
	}
	nodeName, _ := args["node_name"].(string)
	nodeName = strings.TrimSpace(nodeName)
	if len([]rune(nodeName)) < 3 {
		return map[string]any{"error": "node_name 必填且至少 3 个字符"}, true
	}
	vpnType, _ := args["vpn_type"].(string)
	vpnType = strings.TrimSpace(strings.ToLower(vpnType))
	if vpnType == "" {
		vpnType = "gnb"
	}
	if vpnType != "gnb" && vpnType != "wireguard" {
		return map[string]any{"error": "vpn_type 仅支持 gnb 或 wireguard"}, true
	}

	payload := map[string]any{
		"node_name": nodeName,
		"vpn_type":  vpnType,
	}
	if desc, ok := args["description"].(string); ok && strings.TrimSpace(desc) != "" {
		payload["description"] = strings.TrimSpace(desc)
	}

	raw, code, err := s.mcpCloudCall(context.Background(), cred, http.MethodPost, "/api/v1/nodes/quick-create", payload)
	if err != nil {
		return map[string]any{"error": redactSecretsString(err.Error())}, true
	}
	var env struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
		Data    struct {
			Node struct {
				NodeID   any    `json:"node_id"`
				NodeName string `json:"node_name"`
				VpnType  any    `json:"vpn_type"`
				NodeIP   any    `json:"node_ip"`
			} `json:"node"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || code >= 400 || !env.Success {
		msg := env.Message
		if msg == "" {
			msg = fmt.Sprintf("创建节点失败（HTTP %d）", code)
		}
		return map[string]any{"error": redactSecretsString(msg), "http_status": code}, true
	}

	nodeID := anyToString(env.Data.Node.NodeID)
	return map[string]any{
		"success":    true,
		"node_id":    nodeID,
		"node_name":  env.Data.Node.NodeName,
		"vpn_type":   joinAnySlice(env.Data.Node.VpnType),
		"overlay_ip": anyToString(env.Data.Node.NodeIP),
		"next_step":  "请调用 node_claim 认领该 node_id 到本机（需 confirm=true 二次确认）",
	}, false
}

// mcpNodeIssueClaimToken 为指定节点签发一次性绑定凭证（后端 POST /api/v1/nodes/{id}/claim-token）。
// 返回的 claim_token 供手机/终端零登录认领；claim_payload 是可直接渲染成二维码的载荷。
func (s *Server) mcpNodeIssueClaimToken(args map[string]any) (any, bool) {
	cred, errObj := s.mcpRequireCredential()
	if errObj != nil {
		return errObj, true
	}

	nodeID := strings.TrimSpace(anyToString(args["node_id"]))
	if !reNodeIDDigits.MatchString(nodeID) {
		return map[string]any{"error": "node_id 必填且为纯数字（后端路由只接受数字 ID）"}, true
	}

	raw, code, err := s.mcpCloudCall(context.Background(), cred, http.MethodPost, "/api/v1/nodes/"+nodeID+"/claim-token", nil)
	if err != nil {
		return map[string]any{"error": redactSecretsString(err.Error())}, true
	}
	var env struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
		Data    struct {
			NodeID     any    `json:"node_id"`
			NodeName   string `json:"node_name"`
			ClaimToken string `json:"claim_token"`
			ExpiresIn  int    `json:"expires_in"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || code >= 400 || !env.Success {
		msg := env.Message
		if msg == "" {
			msg = fmt.Sprintf("签发引导 Token 失败（HTTP %d）", code)
		}
		return map[string]any{"error": redactSecretsString(msg), "http_status": code}, true
	}
	token := strings.TrimSpace(env.Data.ClaimToken)
	if !re64Hex.MatchString(token) {
		return map[string]any{"error": "后端返回的 claim_token 不是 64 位十六进制"}, true
	}

	return map[string]any{
		"success":       true,
		"node_id":       anyToString(env.Data.NodeID),
		"node_name":     env.Data.NodeName,
		"claim_token":   token,
		"expires_in":    env.Data.ExpiresIn,
		"expires_note":  "一次性凭证：10 分钟内单次有效，认领后立即失效；不含账号登录态",
		"claim_payload": buildClaimPayload(anyToString(env.Data.NodeID), token),
		"cli_command":   "mynet node claim --token " + token,
	}, false
}

// buildClaimPayload 生成手机端认领载荷 mynet://claim?gw=<host>&token=<hex>，
// 形态与 GUI 的 buildClaimQrPayload 一致；gw 取本机已配置网关的 host。
// buildClaimPayload 生成手机端认领载荷 mynet://claim?gw=<host>&token=<hex>&node=<id>，
// 形态与 GUI 的 buildClaimQrPayload 一致；gw 取本机已配置网关的 host。
// node=<id> 让手机端在消费 token 之前就能判断「本机是否已有该设备」，从而先问用户要不要重建密钥。
func buildClaimPayload(nodeID, token string) string {
	host := ""
	if base := firstGateway(); base != "" {
		if u, err := url.Parse(base); err == nil {
			host = u.Host
		}
	}
	var b strings.Builder
	b.WriteString("mynet://claim?")
	if host != "" {
		b.WriteString("gw=" + url.QueryEscape(host) + "&")
	}
	b.WriteString("token=" + url.QueryEscape(token))
	if nid := strings.TrimSpace(nodeID); nid != "" {
		b.WriteString("&node=" + url.QueryEscape(nid))
	}
	return b.String()
}

func (s *Server) readCurrentIdentitySummary() map[string]any {
	if data, err := s.opsJSON([]string{"config", "identity", "--json"}); err == nil && data != nil {
		return redactSecretsValue(data).(map[string]any)
	}
	modePath := filepath.Join(mcpHomeDir(), "mode.json")
	if b, err := os.ReadFile(modePath); err == nil {
		var m map[string]any
		if json.Unmarshal(b, &m) == nil {
			return redactSecretsValue(m).(map[string]any)
		}
	}
	return map[string]any{"mode": "unknown"}
}

func (s *Server) mcpNodeClaim(args map[string]any) (any, bool) {
	nodeID, _ := args["node_id"].(string)
	nodeID = strings.TrimSpace(nodeID)
	token, _ := args["token"].(string)
	token = strings.TrimSpace(token)
	vpnType, _ := args["vpn_type"].(string)
	vpnType = strings.TrimSpace(strings.ToLower(vpnType))
	endpoint, _ := args["endpoint"].(string)
	endpoint = strings.TrimSpace(endpoint)

	if nodeID == "" && token == "" {
		return map[string]any{"error": "node_id 或 token 必须提供其一"}, true
	}
	if nodeID != "" && token != "" {
		return map[string]any{"error": "node_id 与 token 不能同时传入"}, true
	}
	if nodeID != "" {
		if strings.HasPrefix(nodeID, "-") {
			return map[string]any{"error": fmt.Sprintf("node_id 不能以 - 开头: %q", nodeID)}, true
		}
		if strings.ContainsAny(nodeID, "/\\ \t\n") {
			return map[string]any{"error": fmt.Sprintf("node_id 含非法字符: %q", nodeID)}, true
		}
	}
	if token != "" {
		if strings.HasPrefix(token, "-") || !re64Hex.MatchString(token) {
			return map[string]any{"error": "token 必须为 64 位十六进制字符串"}, true
		}
	}
	if vpnType != "" && vpnType != "gnb" && vpnType != "wireguard" {
		return map[string]any{"error": "vpn_type 仅支持 gnb 或 wireguard"}, true
	}
	if endpoint != "" && strings.HasPrefix(endpoint, "-") {
		return map[string]any{"error": fmt.Sprintf("endpoint 非法: %q", endpoint)}, true
	}

	// 非引导 token 路径需要本机登录凭证
	if token == "" {
		if _, errObj := s.mcpRequireCredential(); errObj != nil {
			return errObj, true
		}
	}

	confirm, _ := args["confirm"].(bool)
	currentIdentity := s.readCurrentIdentitySummary()
	if !confirm {
		msg := "node_claim 会切换本机活动节点身份（旧身份文件保留，可通过 config_use 切回）。"
		if token != "" {
			msg += "引导 token 路径还会重建该节点密钥：本机原有私钥将被替换、失效，旧设备与已同步旧公钥的对端会失联。"
		}
		msg += "请携带 confirm=true 重新调用以执行认领。"
		return map[string]any{
			"confirmation_required": true,
			"current_identity":      currentIdentity,
			"target_node_id":        nodeID,
			"using_bootstrap_token": token != "",
			"rebuilds_node_keys":    token != "",
			"recoverable_via":       "config_use",
			"message":               msg,
		}, false
	}

	var argv []string
	if token != "" {
		// confirm=true 已由本工具二次确认过，等价于用户批准重建密钥；
		// 不带 --rebuild-keys 时 CLI 会对「本机已有该设备」直接拒绝（退出码 3）。
		argv = []string{"node", "claim", "--token", token, "--rebuild-keys"}
		if vpnType != "" {
			argv = append(argv, "--vpn-type", vpnType)
		}
	} else {
		argv = []string{"node", "claim", nodeID}
		if vpnType != "" {
			argv = append(argv, "--vpn-type", vpnType)
		}
		if endpoint != "" {
			argv = append(argv, "--endpoint", endpoint)
		}
	}

	claimOut, claimErr := s.runMCPOps(argv)
	claimOut = redactSecretsValue(claimOut)
	if claimErr {
		return map[string]any{
			"success":      false,
			"claim_output": claimOut,
		}, true
	}

	checkOut, checkErr := s.runMCPOps([]string{"check"})
	checkOut = redactSecretsValue(checkOut)
	return map[string]any{
		"success":           !checkErr,
		"previous_identity": currentIdentity,
		"current_identity":  s.readCurrentIdentitySummary(),
		"claim_output":      claimOut,
		"check":             checkOut,
		"recoverable_via":   "config_use",
	}, checkErr
}

func (s *Server) mcpConfigUse(args map[string]any) (any, bool) {
	mode, _ := args["mode"].(string)
	mode = strings.TrimSpace(strings.ToLower(mode))
	if mode == "" {
		mode = "online"
	}
	if mode != "online" && mode != "local" {
		return map[string]any{"error": "mode 仅支持 online 或 local"}, true
	}

	if mode == "local" {
		res, isErr := s.runMCPOps([]string{"config", "use", "local"})
		return map[string]any{"success": !isErr, "mode": "local", "result": redactSecretsValue(res)}, isErr
	}

	tenantID, _ := args["tenant_id"].(string)
	tenantID = strings.TrimSpace(tenantID)
	nodeID, _ := args["node_id"].(string)
	nodeID = strings.TrimSpace(nodeID)

	if tenantID == "" || strings.HasPrefix(tenantID, "-") {
		return map[string]any{"error": "online 模式必须提供合法的 tenant_id"}, true
	}
	if nodeID != "" && (strings.HasPrefix(nodeID, "-") || strings.ContainsAny(nodeID, "/\\ \t\n")) {
		return map[string]any{"error": fmt.Sprintf("node_id 非法: %q", nodeID)}, true
	}

	argv := []string{"config", "use", "online", "--tenant", tenantID}
	if nodeID != "" {
		argv = append(argv, "--node", nodeID)
	}
	res, isErr := s.runMCPOps(argv)
	return map[string]any{
		"success":   !isErr,
		"mode":      "online",
		"tenant_id": tenantID,
		"node_id":   nodeID,
		"result":    redactSecretsValue(res),
	}, isErr
}

func anyToString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case float64:
		return strconv.FormatInt(int64(x), 10)
	case int64:
		return strconv.FormatInt(x, 10)
	case int:
		return strconv.Itoa(x)
	default:
		return fmt.Sprintf("%v", x)
	}
}

func joinAnySlice(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		parts := make([]string, 0, len(x))
		for _, item := range x {
			if s := anyToString(item); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ",")
	default:
		return anyToString(v)
	}
}

func nodeIPLongToStr(v any) string {
	switch x := v.(type) {
	case float64:
		n := uint32(x)
		if n == 0 {
			return ""
		}
		return fmt.Sprintf("%d.%d.%d.%d", (n>>24)&0xff, (n>>16)&0xff, (n>>8)&0xff, n&0xff)
	case string:
		if strings.Contains(x, ".") {
			return x
		}
		if n, err := strconv.ParseUint(x, 10, 32); err == nil && n > 0 {
			return fmt.Sprintf("%d.%d.%d.%d", (n>>24)&0xff, (n>>16)&0xff, (n>>8)&0xff, n&0xff)
		}
		return x
	default:
		return ""
	}
}
