package localapi

import (
	"encoding/json"
	"github.com/mynet-club/mynet_agent/shared/upgradeprotocol"
	"net/http"
)

// UpgradeComponentStatus 单个组件的检查/升级状态。
type UpgradeComponentStatus struct {
	Component        string `json:"component"`
	Product          string `json:"product,omitempty"`
	State            string `json:"state"`
	CurrentVersion   string `json:"current_version,omitempty"`
	AvailableVersion string `json:"available_version,omitempty"`
	Message          string `json:"message,omitempty"`
	Error            string `json:"error,omitempty"`
}

// UpgradeManifestComponentStatus 全组件版本映射对齐的单组件状态（用于 GUI 折叠只读展示与强制拉齐校验）。
type UpgradeManifestComponentStatus struct {
	Name            string `json:"name"`
	Required        bool   `json:"required"`
	Aligned         bool   `json:"aligned"`
	ExpectedVersion string `json:"expected_version,omitempty"`
	ActualVersion   string `json:"actual_version,omitempty"`
	ExpectedSHA256  string `json:"expected_sha256,omitempty"`
	ActualSHA256    string `json:"actual_sha256,omitempty"`
	Delivery        string `json:"delivery,omitempty"`
	Reason          string `json:"reason,omitempty"`
}

// UpgradeClientHelloRequest /api/v1/upgrade/client-hello 请求体（由 Desktop 壳或 Lite 托盘上报真实版本与二进制指纹）。
type UpgradeClientHelloRequest struct {
	ClientType       string `json:"client_type"` // desktop | lite | cli | browser
	DesktopVersion   string `json:"desktop_version,omitempty"`
	DesktopExePath   string `json:"desktop_exe_path,omitempty"`
	DesktopExeSHA256 string `json:"desktop_exe_sha256,omitempty"`
	TrayBundled      bool   `json:"tray_bundled,omitempty"`
}

// UpgradeStatusResponse /api/v1/upgrade/status 返回结构（由组合根注入，localapi 不反向 import mynet）。
type UpgradeStatusResponse struct {
	ReleaseBuild            string                            `json:"release_build,omitempty"`
	Enabled                 bool                              `json:"enabled"`
	Channel                 string                            `json:"channel"`
	Mode                    string                            `json:"mode"`
	CheckIntervalHours      int                               `json:"check_interval_hours"`
	MaintenanceWindow       string                            `json:"maintenance_window"`
	PinnedVersion           string                            `json:"pinned_version,omitempty"`
	RequireSignature        bool                              `json:"require_signature"`
	CurrentVersion          string                            `json:"current_version"`
	AvailableVersion        string                            `json:"available_version,omitempty"`
	AgentProduct            string                            `json:"agent_product,omitempty"`
	LastCheckAt             int64                             `json:"last_check_at"`
	LastResult              string                            `json:"last_result"`
	LastError               string                            `json:"last_error,omitempty"`
	PendingRollback         bool                              `json:"pending_rollback"`
	Components              map[string]string                 `json:"components,omitempty"`
	ComponentStates         map[string]UpgradeComponentStatus `json:"component_states,omitempty"`
	InstallMode             string                            `json:"install_mode,omitempty"`
	InstalledProductVersion string                            `json:"installed_product_version,omitempty"`
	TargetProductVersion    string                            `json:"target_product_version,omitempty"`
	ManifestLoaded          bool                              `json:"manifest_loaded"`
	ManifestAligned         bool                              `json:"manifest_aligned"`
	MisalignedComponents    []string                          `json:"misaligned_components,omitempty"`
	ManifestComponents      []UpgradeManifestComponentStatus  `json:"manifest_components,omitempty"`
	MCPToolsDigest          string                            `json:"mcp_tools_digest,omitempty"`
	GUITreeSHA256           string                            `json:"gui_tree_sha256,omitempty"`
	ClientHello             *UpgradeClientHelloRequest        `json:"client_hello,omitempty"`
}

// UpgradeConfigPatch /api/v1/upgrade/config 写请求。
type UpgradeConfigPatch struct {
	Enabled            *bool   `json:"enabled,omitempty"`
	Channel            *string `json:"channel,omitempty"`
	Mode               *string `json:"mode,omitempty"`
	CheckIntervalHours *int    `json:"check_interval_hours,omitempty"`
	MaintenanceWindow  *string `json:"maintenance_window,omitempty"`
	PinnedVersion      *string `json:"pinned_version,omitempty"`
}

// UpgradeRunRequest /api/v1/upgrade/run 写请求。
type UpgradeRunRequest struct {
	upgradeprotocol.ExecuteRequest
	Channel   string `json:"channel,omitempty"`
	Component string `json:"component,omitempty"`
}

func (s *Server) registerUpgradeRoutes() {
	s.mux.HandleFunc("/api/v1/upgrade/plan", getOnly(s.handleUpgradePlan))
	s.mux.HandleFunc("/api/v1/upgrade/rollback", s.withConfigMutation(s.handleUpgradeRollbackV2))
	s.mux.HandleFunc("/api/v1/upgrade/status", getOnly(s.handleUpgradeStatus))
	s.mux.HandleFunc("/api/v1/upgrade/check", s.withConfigMutation(s.handleUpgradeCheck))
	s.mux.HandleFunc("/api/v1/upgrade/config", s.withConfigMutation(s.handleUpgradeConfig))
	s.mux.HandleFunc("/api/v1/upgrade/run", s.withConfigMutation(s.handleUpgradeRun))
	s.mux.HandleFunc("/api/v1/upgrade/client-hello", s.handleUpgradeClientHello)
}

func (s *Server) handleUpgradeClientHello(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "error": "method not allowed"})
		return
	}
	if s.UpgradeClientHello == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"success": false, "error": "upgrade client-hello not configured"})
		return
	}
	var req UpgradeClientHelloRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": "invalid json: " + err.Error()})
		return
	}
	res, err := s.UpgradeClientHello(req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": res})
}

func (s *Server) handleUpgradeStatus(w http.ResponseWriter, r *http.Request) {
	if s.UpgradeStatusV2 != nil {
		result, enabled, err := s.UpgradeStatusV2(r.Context())
		if enabled || err != nil {
			if err == nil && s.UpgradeStatus != nil {
				if merged, ok := mergeUpgradeStatusWithV2(s.UpgradeStatus(), result); ok {
					writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": merged})
					return
				}
			}
			writeUpdaterResponse(w, result, err)
			return
		}
	}
	if s.UpgradeStatus == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{
			"success": false,
			"error":   "upgrade manager not configured",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"data":    s.UpgradeStatus(),
	})
}

// mergeUpgradeStatusWithV2 merges legacy policy/status fields (channel, enabled,
// current_version, etc.) with the V2 transaction payload so desktop/GUI/MCP callers
// can read both policy metadata and V2 transaction state from /api/v1/upgrade/status.
func mergeUpgradeStatusWithV2(base UpgradeStatusResponse, v2 any) (map[string]any, bool) {
	baseRaw, err := json.Marshal(base)
	if err != nil {
		return nil, false
	}
	var merged map[string]any
	if err := json.Unmarshal(baseRaw, &merged); err != nil {
		return nil, false
	}
	v2Raw, err := json.Marshal(v2)
	if err != nil {
		return nil, false
	}
	var tx map[string]any
	if err := json.Unmarshal(v2Raw, &tx); err != nil || tx == nil {
		return nil, false
	}
	for k, v := range tx {
		merged[k] = v
	}
	return merged, true
}

func (s *Server) handleUpgradeCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "error": "method not allowed"})
		return
	}
	comp := r.URL.Query().Get("component")
	if comp != "" && s.UpgradeCheckComponent != nil {
		res, err := s.UpgradeCheckComponent(comp)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"success": false, "error": err.Error(), "data": res})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": res})
		return
	}
	check := s.UpgradeCheck
	if comp == "agent" {
		check = s.UpgradeCheckAgent
	}
	if check == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"success": false, "error": "upgrade check not configured"})
		return
	}
	res, err := check()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"success": false, "error": err.Error(), "data": res})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": res})
}

func (s *Server) handleUpgradeConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "error": "method not allowed"})
		return
	}
	if s.UpgradeConfigure == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"success": false, "error": "upgrade config not configured"})
		return
	}
	var patch UpgradeConfigPatch
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": "invalid json: " + err.Error()})
		return
	}
	res, err := s.UpgradeConfigure(patch)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": res})
}

func (s *Server) handleUpgradeRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "error": "method not allowed"})
		return
	}
	var req UpgradeRunRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": "invalid json: " + err.Error()})
			return
		}
	}
	if req.PlanID != "" || req.Key != "" || req.Generation != "" || req.Package != "" || req.Confirmed {
		req.ExecuteRequest.Channel = req.Channel
		s.executeUpgradeV2(w, r, "run", req.ExecuteRequest)
		return
	}
	if s.UpgradeRun == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"success": false, "error": "upgrade runner not configured"})
		return
	}
	res, err := s.UpgradeRun(req.Channel, req.Component)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error(), "data": res})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": res})
}
