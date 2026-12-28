package localapi

import (
	"encoding/json"
	"net/http"
	"runtime"
	"strings"

	"github.com/mynet-club/mynet_agent/shared/creds"
)

func (s *Server) machineID() string {
	if s.MachineID != nil {
		if mid := strings.TrimSpace(s.MachineID()); mid != "" {
			return mid
		}
	}
	return s.fingerprint()
}

// handleWizardResolveMachine 探测本机稳定机器码在云端的绑定状态。
//
// 浏览器不持有 token：本面读取 conf/credential.json 经 gateway /v1/relay 调用
// POST /api/v1/nodes/resolve-machine，透传云端匹配结果或新机分组候选列表。
func (s *Server) handleWizardResolveMachine(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "POST only"})
		return
	}
	cred, errObj := s.mcpRequireCredential()
	if errObj != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"success":    false,
			"code":       "need_login",
			"need_login": true,
			"message":    "请先登录账号",
		})
		return
	}

	mid := s.machineID()
	if mid == "" {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"success": false,
			"message": "无法获取本机机器码",
		})
		return
	}

	payload := map[string]any{
		"machine_id": mid,
		"hostname":   machineName(),
	}

	// Only send the active identity's public half when the local pair exists.
	if keys, err := s.opsJSON([]string{"config", "keys", "show", "--json"}); err == nil && keys["has_private"] == true && keys["mode"] == "online" {
		if pub, ok := keys["public_hex"].(string); ok && strings.TrimSpace(pub) != "" {
			payload["public_key"] = strings.TrimSpace(pub)
		}
	}
	raw, code, err := s.mcpCloudCall(r.Context(), cred, http.MethodPost, "/api/v1/nodes/resolve-machine", payload)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"success": false,
			"message": "云端节点探测失败: " + redactSecretsString(err.Error()),
		})
		return
	}

	s.forwardCloudWizardJSON(w, code, raw, cred.TenantID, mid)
}

// BindingRevision lets a paused daemon notice a successful local rebind.
func (s *Server) BindingRevision() uint64 { return s.bindingRevision.Load() }

// handleWizardBindMachine 将云端已有节点（待认领或换机迁移）绑定到本机机器码。
//
// POST {"node_id":"123456","force":false}
func (s *Server) handleWizardBindMachine(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "POST only"})
		return
	}
	cred, errObj := s.mcpRequireCredential()
	if errObj != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"success":    false,
			"code":       "need_login",
			"need_login": true,
			"message":    "请先登录账号",
		})
		return
	}

	var body struct {
		NodeID       any    `json:"node_id"`
		SeparateFrom string `json:"separate_from"`
		PrivateHex   string `json:"private_hex"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "bad json"})
		return
	}
	nodeID := strings.TrimSpace(anyToStrSafe(body.NodeID))
	if !reNodeIDDigits.MatchString(nodeID) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "node_id 必填且为纯数字"})
		return
	}

	connect := r.URL.Path == "/api/v1/wizard/bind-connect" || r.URL.Path == "/api/v1/wizard/deploy-connect"
	if connect && cred.TenantID == "" {
		writeJSON(w, 400, map[string]any{"success": false, "message": "需要当前网络区和本机身份"})
		return
	}
	mid, commit, ok := s.prepareDeployment(w, body.SeparateFrom)
	if !ok {
		return
	}
	payload := map[string]any{
		"machine_id": mid,
		"force":      false, // Legacy clients cannot override the online check.
	}

	raw, code, err := s.mcpCloudCall(r.Context(), cred, http.MethodPost, "/api/v1/nodes/"+nodeID+"/bind-machine", payload)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"success": false,
			"message": "部署节点失败: " + redactSecretsString(err.Error()),
		})
		return
	}

	if current, _, err := creds.LoadCredentialStatus(); err != nil || !creds.SameAccount(cred, current) {
		writeJSON(w, 409, map[string]any{"success": false, "code": "account_changed", "message": "账号或网络区已切换，请重新检测"})
		return
	}
	if code >= 200 && code < 300 {
		defer s.bindingRevision.Add(1)
	}
	if connect && code >= 200 && code < 300 {
		if !s.commitSeparateMachine(w, raw, mid, nodeID, commit) {
			return
		}
		var importKey func() error
		if priv := strings.TrimSpace(body.PrivateHex); priv != "" {
			importKey = func() error {
				_, kerr := s.opsJSONStdin(
					[]string{"config", "keys", "set", "--json", "--private-stdin", "--node-id", nodeID},
					priv+"\n",
				)
				return kerr
			}
		}
		writeConnection(w, s.nodeOperations().DeployWithOptions(raw, cred.TenantID, nodeID, s.execMynetStd, importKey))
		return
	}
	s.finishDeployment(w, code, raw, cred.TenantID, mid, nodeID, commit)
}

// handleWizardAutoCreate 零干预为本机自动创建节点并绑定机器码（自动分配连续 IP / 自动建连续池）。
//
// POST {"node_name":"Arthur-MacBook-Pro","vpn_type":"gnb","connect":true}
func (s *Server) handleWizardAutoCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "POST only"})
		return
	}
	cred, errObj := s.mcpRequireCredential()
	if errObj != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"success":    false,
			"code":       "need_login",
			"need_login": true,
			"message":    "请先登录账号",
		})
		return
	}

	var body struct {
		SeparateFrom string `json:"separate_from"`
		NodeName     string `json:"node_name"`
		VpnType      string `json:"vpn_type"`
		Description  string `json:"description"`
		Connect      bool   `json:"connect"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "bad json"})
		return
	}

	body.Connect = body.Connect || r.URL.Path == "/api/v1/wizard/create-connect"
	if body.Connect && strings.TrimSpace(cred.TenantID) == "" {
		writeJSON(w, 400, map[string]any{"success": false, "message": "缺少网络区，请重新登录"})
		return
	}
	nodeName := strings.TrimSpace(body.NodeName)
	if nodeName == "" {
		nodeName = machineName()
	}
	vpnType := strings.TrimSpace(strings.ToLower(body.VpnType))
	if vpnType == "" {
		vpnType = "gnb"
	}

	mid, commit, ok := s.prepareDeployment(w, body.SeparateFrom)
	if !ok {
		return
	}
	payload := map[string]any{
		"machine_id": mid,
		"node_name":  nodeName,
		"vpn_type":   vpnType,
		"device_os":  runtime.GOOS,
	}
	if desc := strings.TrimSpace(body.Description); desc != "" {
		payload["description"] = desc
	}

	raw, code, err := s.mcpCloudCall(r.Context(), cred, http.MethodPost, "/api/v1/nodes/auto-create", payload)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"success": false,
			"message": "自动创建节点失败: " + redactSecretsString(err.Error()),
		})
		return
	}

	if current, _, err := creds.LoadCredentialStatus(); err != nil || !creds.SameAccount(cred, current) {
		writeJSON(w, 409, map[string]any{"success": false, "code": "account_changed", "message": "账号或网络区已切换，请重新检测"})
		return
	}
	if body.Connect && code >= 200 && code < 300 {
		var createdResp struct {
			Success bool `json:"success"`
			Data    struct {
				Created *bool `json:"created"`
				Node    struct {
					ID     json.RawMessage `json:"node_id"`
					NodeIP string          `json:"node_ip"`
				} `json:"node"`
			} `json:"data"`
		}
		if json.Unmarshal(raw, &createdResp) == nil && createdResp.Success {
			if createdResp.Data.Created != nil && !*createdResp.Data.Created {
				s.finishDeployment(w, code, raw, cred.TenantID, mid, "", commit)
				return
			}
			nodeID := strings.Trim(string(createdResp.Data.Node.ID), `"`)
			if reNodeIDDigits.MatchString(nodeID) && cred.TenantID != "" {
				if !s.commitSeparateMachine(w, raw, mid, nodeID, commit) {
					return
				}
				out := s.nodeOperations().DeployWithOptions(raw, cred.TenantID, nodeID, s.execMynetStd, nil)
				out.Data = map[string]any{
					"created":    true,
					"tenant_id":  cred.TenantID,
					"machine_id": mid,
					"node": map[string]any{
						"node_id": nodeID,
						"node_ip": createdResp.Data.Node.NodeIP,
					},
				}
				writeConnection(w, out)
				return
			}
		}
		writeJSON(w, 502, map[string]any{"success": false, "retryable": false, "message": "云端未确认新建节点，已停止接入"})
		return
	}

	s.finishDeployment(w, code, raw, cred.TenantID, mid, "", commit)
}

func (s *Server) prepareDeployment(w http.ResponseWriter, separateFrom string) (string, func() error, bool) {
	mid := s.machineID()
	var commit func() error
	if separateFrom != "" {
		if separateFrom != mid || s.PrepareSeparateMachine == nil {
			writeJSON(w, 409, map[string]any{"success": false, "message": "设备身份已变化，请重新检测"})
			return "", nil, false
		}
		var prepareErr error
		mid, commit, prepareErr = s.PrepareSeparateMachine()
		if prepareErr != nil || mid == "" || mid == separateFrom || commit == nil {
			writeJSON(w, 500, map[string]any{"success": false, "message": "无法保存独立设备身份"})
			return "", nil, false
		}
	}
	return mid, commit, true
}

func (s *Server) commitSeparateMachine(w http.ResponseWriter, raw []byte, mid, expectedID string, commit func() error) bool {
	if commit == nil {
		return true
	}
	var result struct {
		Success bool
		Data    struct {
			Node struct {
				ID      json.RawMessage `json:"node_id"`
				Machine string          `json:"machine_id"`
			}
		}
	}
	if json.Unmarshal(raw, &result) != nil || (expectedID != "" && strings.Trim(string(result.Data.Node.ID), `"`) != expectedID) || !result.Success || result.Data.Node.Machine != mid || !reNodeIDDigits.MatchString(strings.Trim(string(result.Data.Node.ID), `"`)) {
		writeJSON(w, 502, map[string]any{"success": false, "message": "云端未确认独立设备身份，请重试"})
		return false
	}
	if commit() != nil {
		writeJSON(w, 500, map[string]any{"success": false, "message": "本机保存身份失败，请重试"})
		return false
	}
	return true
}

func (s *Server) finishDeployment(w http.ResponseWriter, code int, raw []byte, tenantID, mid, expectedID string, commit func() error) {
	if commit != nil && code >= 200 && code < 300 {
		if !s.commitSeparateMachine(w, raw, mid, expectedID, commit) {
			return
		}
	}
	s.forwardCloudWizardJSON(w, code, raw, tenantID, mid)
}

func (s *Server) forwardCloudWizardJSON(w http.ResponseWriter, code int, raw []byte, tenantID, machineID string) {
	if code == http.StatusUnauthorized {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"success":    false,
			"code":       "need_login",
			"need_login": true,
			"message":    "登录已失效，请重新登录",
		})
		return
	}

	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = w.Write(raw)
		return
	}

	if data, ok := obj["data"].(map[string]any); ok && data != nil {
		if tenantID != "" {
			data["tenant_id"] = tenantID
		}
		data["hostname"] = machineName()
		data["machine_id"] = machineID
	}

	writeJSON(w, code, obj)
}
