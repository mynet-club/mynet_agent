package localapi

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// ShareLocalConfig 本机共享文件夹状态模型（对应 $MYNET_HOME/conf/local/share.json）。
type ShareLocalConfig struct {
	Enabled      bool   `json:"enabled"`
	AllowFriends bool   `json:"allow_friends"`
	Path         string `json:"path"`
	ShareName    string `json:"share_name"`
	Username     string `json:"username"`
	BindVIP      string `json:"bind_vip,omitempty"`
	Running      bool   `json:"running"`
	ErrorCode    string `json:"error_code,omitempty"`
	Guidance     string `json:"guidance,omitempty"`
	UpdatedAt    string `json:"updated_at,omitempty"`
}

func (s *Server) registerShareRoutes() {
	s.mux.HandleFunc("/api/v1/share/config", s.handleShareConfig)
	s.mux.HandleFunc("/api/v1/share/serve", s.withConfigMutation(s.handleShareServe))
	s.mux.HandleFunc("/api/v1/share/mount", s.handleShareMount)
	s.mux.HandleFunc("/api/v1/share/open", s.handleShareOpen)
}

func unwrapShareOpsOutput(out any) any {
	m, ok := out.(map[string]any)
	if !ok {
		return out
	}
	raw, ok := m["stdout"].(string)
	if !ok {
		return out
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return out
	}
	var parsed any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return out
	}
	return parsed
}

func (s *Server) shareConfigPath() string {
	dir := s.cfg.ProxyConfDir
	if strings.TrimSpace(dir) == "" {
		home := os.Getenv("MYNET_HOME")
		if strings.TrimSpace(home) == "" {
			home = "."
		}
		dir = filepath.Join(home, "conf", "local")
	}
	return filepath.Join(dir, "share.json")
}

func (s *Server) readLocalShareConfig() ShareLocalConfig {
	home, _ := os.UserHomeDir()
	defaultPath := filepath.Join(home, "MyNet 共享")
	if strings.TrimSpace(home) == "" {
		defaultPath = filepath.Join(os.TempDir(), "MyNetShare")
	}
	cfg := ShareLocalConfig{
		Enabled:      false,
		AllowFriends: true,
		Path:         defaultPath,
		ShareName:    "MyNetShare",
		Username:     "mynetshare",
	}
	if raw, err := os.ReadFile(s.shareConfigPath()); err == nil {
		_ = json.Unmarshal(raw, &cfg)
	}
	if strings.TrimSpace(cfg.Path) == "" {
		cfg.Path = defaultPath
	}
	if strings.TrimSpace(cfg.ShareName) == "" {
		cfg.ShareName = "MyNetShare"
	}
	if strings.TrimSpace(cfg.Username) == "" {
		cfg.Username = "mynetshare"
	}
	return cfg
}

func (s *Server) handleShareConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if s.Ops != nil {
			if out, err := s.Ops([]string{"share", "status"}); err == nil && out != nil {
				writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": unwrapShareOpsOutput(out)})
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": s.readLocalShareConfig()})

	case http.MethodPut, http.MethodPost:
		var body struct {
			Path         *string `json:"path"`
			ShareName    *string `json:"share_name"`
			Enabled      *bool   `json:"enabled"`
			AllowFriends *bool   `json:"allow_friends"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "invalid json"})
			return
		}
		argv := []string{"share", "config"}
		if body.Path != nil && strings.TrimSpace(*body.Path) != "" {
			argv = append(argv, "--path", strings.TrimSpace(*body.Path))
		}
		if body.ShareName != nil && strings.TrimSpace(*body.ShareName) != "" {
			argv = append(argv, "--share-name", strings.TrimSpace(*body.ShareName))
		}
		if body.Enabled != nil {
			argv = append(argv, "--enabled", fmt.Sprintf("%t", *body.Enabled))
		}
		if body.AllowFriends != nil {
			argv = append(argv, "--allow-friends", fmt.Sprintf("%t", *body.AllowFriends))
		}
		if s.Ops != nil {
			out, err := s.Ops(argv)
			if err != nil {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
					"success": false,
					"message": err.Error(),
					"data":    unwrapShareOpsOutput(out),
				})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": unwrapShareOpsOutput(out)})
			return
		}
		// 仅用于无 Ops 的单测兜底
		cfg := s.readLocalShareConfig()
		if body.Path != nil && strings.TrimSpace(*body.Path) != "" {
			cfg.Path = filepath.Clean(strings.TrimSpace(*body.Path))
		}
		if body.ShareName != nil && strings.TrimSpace(*body.ShareName) != "" {
			cfg.ShareName = strings.TrimSpace(*body.ShareName)
		}
		if body.Enabled != nil {
			cfg.Enabled = *body.Enabled
		}
		if body.AllowFriends != nil {
			cfg.AllowFriends = *body.AllowFriends
		}
		_ = os.MkdirAll(filepath.Dir(s.shareConfigPath()), 0o755)
		if raw, err := json.MarshalIndent(cfg, "", "  "); err == nil {
			_ = os.WriteFile(s.shareConfigPath(), raw, 0o600)
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": cfg})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "GET|PUT only"})
	}
}

func (s *Server) handleShareServe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "POST only"})
		return
	}
	var body struct {
		Action string `json:"action"`
		VIP    string `json:"vip"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "invalid json"})
		return
	}
	action := strings.ToLower(strings.TrimSpace(body.Action))
	if action != "start" && action != "stop" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "action must be start or stop"})
		return
	}
	vip := strings.TrimSpace(body.VIP)
	if action == "start" && vip == "" {
		// 尝试从本机 node-status 自动获取组网虚拟 IP
		if nsRaw, err := s.callLocalJSON(http.MethodGet, "/api/v1/node-status", nil); err == nil {
			if m, ok := nsRaw.(map[string]any); ok {
				if v, ok := m["overlay_ip"].(string); ok {
					vip = strings.TrimSpace(strings.Split(v, "/")[0])
				}
			}
		}
	}
	if action == "start" && net.ParseIP(vip) == nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"success":    false,
			"error_code": "SHARE_OVERLAY_VIP_REQUIRED",
			"message":    "未检测到本机组网虚拟 IP，拒绝开启共享文件夹（禁止暴露至局域网）",
		})
		return
	}
	if s.Ops == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "message": "executor unavailable"})
		return
	}
	argv := []string{"share", "serve", action}
	if vip != "" {
		argv = append(argv, "--vip", vip)
	}
	out, err := s.Ops(argv)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"success": false,
			"message": err.Error(),
			"data":    unwrapShareOpsOutput(out),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": unwrapShareOpsOutput(out)})
}

func (s *Server) handleShareMount(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "POST only"})
		return
	}
	var body struct {
		VIP       string `json:"vip"`
		ShareName string `json:"share_name"`
		Username  string `json:"username"`
		Password  string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "invalid json"})
		return
	}
	vip := strings.TrimSpace(body.VIP)
	if net.ParseIP(vip) == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "invalid overlay vip"})
		return
	}
	if s.Ops == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "message": "executor unavailable"})
		return
	}
	argv := []string{"share", "mount", "--vip", vip}
	if strings.TrimSpace(body.ShareName) != "" {
		argv = append(argv, "--share", strings.TrimSpace(body.ShareName))
	}
	if strings.TrimSpace(body.Username) != "" {
		argv = append(argv, "--user", strings.TrimSpace(body.Username))
	}
	if body.Password != "" {
		argv = append(argv, "--pass", body.Password)
	}
	out, err := s.Ops(argv)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"success": false,
			"message": err.Error(),
			"data":    unwrapShareOpsOutput(out),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": unwrapShareOpsOutput(out)})
}

func (s *Server) handleShareOpen(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "POST only"})
		return
	}
	if s.Ops == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "message": "executor unavailable"})
		return
	}
	out, err := s.Ops([]string{"share", "open"})
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"success": false,
			"message": err.Error(),
			"data":    unwrapShareOpsOutput(out),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": unwrapShareOpsOutput(out)})
}

// safeSharePath 严格限制相对路径落在授权共享根目录内部，阻止 ../ 与符号链接逃逸。
func safeSharePath(rootDir, relPath string) (string, error) {
	rootAbs, err := filepath.Abs(strings.TrimSpace(rootDir))
	if err != nil || rootAbs == "" {
		return "", fmt.Errorf("invalid share root")
	}
	rootReal, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		rootReal = filepath.Clean(rootAbs)
	}

	rel := strings.TrimSpace(relPath)
	if rel == "" || rel == "." || rel == "/" {
		return rootReal, nil
	}
	if filepath.IsAbs(rel) {
		return "", fmt.Errorf("absolute path not allowed")
	}
	cleaned := filepath.Clean(rel)
	if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("path traversal rejected")
	}

	candidate := filepath.Join(rootReal, cleaned)
	if resolved, err := filepath.EvalSymlinks(candidate); err == nil {
		candidate = resolved
	} else if parentReal, perr := filepath.EvalSymlinks(filepath.Dir(candidate)); perr == nil {
		candidate = filepath.Join(parentReal, filepath.Base(candidate))
	}

	sep := string(os.PathSeparator)
	if candidate != rootReal && !strings.HasPrefix(candidate, rootReal+sep) {
		return "", fmt.Errorf("path escapes share root")
	}
	return candidate, nil
}
