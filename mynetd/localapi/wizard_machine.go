package localapi

import (
	"encoding/json"
	"net/http"
	"strings"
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
		NodeID any  `json:"node_id"`
		Force  bool `json:"force"`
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

	mid := s.machineID()
	payload := map[string]any{
		"machine_id": mid,
		"force":      body.Force,
	}

	raw, code, err := s.mcpCloudCall(r.Context(), cred, http.MethodPost, "/api/v1/nodes/"+nodeID+"/bind-machine", payload)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"success": false,
			"message": "绑定节点失败: " + redactSecretsString(err.Error()),
		})
		return
	}

	s.forwardCloudWizardJSON(w, code, raw, cred.TenantID, mid)
}

// handleWizardAutoCreate 零干预为本机自动创建节点并绑定机器码（自动分配连续 IP / 自动建连续池）。
//
// POST {"node_name":"Arthur-MacBook-Pro","vpn_type":"gnb"}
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
		NodeName    string `json:"node_name"`
		VpnType     string `json:"vpn_type"`
		Description string `json:"description"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "bad json"})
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

	mid := s.machineID()
	payload := map[string]any{
		"machine_id": mid,
		"node_name":  nodeName,
		"vpn_type":   vpnType,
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

	s.forwardCloudWizardJSON(w, code, raw, cred.TenantID, mid)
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
