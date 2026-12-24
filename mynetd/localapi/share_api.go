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
	Enabled      bool     `json:"enabled"`
	Writable     bool     `json:"writable"`
	AllowedIPs   []string `json:"allowed_ips"`
	AllowFriends bool     `json:"allow_friends"`
	Path         string   `json:"path"`
	ShareName    string   `json:"share_name"`
	Username     string   `json:"username"`
	BindVIP      string   `json:"bind_vip,omitempty"`
	Running      bool     `json:"running"`
	ErrorCode    string   `json:"error_code,omitempty"`
	Guidance     string   `json:"guidance,omitempty"`
	UpdatedAt    string   `json:"updated_at,omitempty"`
}

func (s *Server) registerShareRoutes() {
	s.mux.HandleFunc("/api/v1/share/config", s.handleShareConfig)
	s.mux.HandleFunc("/api/v1/share/serve", s.withConfigMutation(s.handleShareServe))
	s.mux.HandleFunc("/api/v1/share/mount", s.handleShareMount)
	s.mux.HandleFunc("/api/v1/share/mounts", s.handleShareMounts)
	s.mux.HandleFunc("/api/v1/share/unmount", s.handleShareUnmount)
	s.mux.HandleFunc("/api/v1/share/open", s.handleShareOpen)
}

func unwrapShareOpsOutput(out any) (map[string]any, error) {
	if out == nil {
		return nil, fmt.Errorf("empty executor output")
	}
	m, ok := out.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("unexpected executor output shape")
	}
	if raw, hasStdout := m["stdout"]; hasStdout {
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("invalid executor stdout")
		}
		s = strings.TrimSpace(s)
		if s == "" {
			return nil, fmt.Errorf("empty executor stdout")
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(s), &parsed); err != nil {
			return nil, fmt.Errorf("invalid json from executor")
		}
		return parsed, nil
	}
	// 直接 DTO：拒绝泄漏执行器内部信封字段
	sanitized := make(map[string]any, len(m))
	for k, v := range m {
		if k == "argv" || k == "bin" || k == "stderr" || k == "stdout" {
			continue
		}
		sanitized[k] = v
	}
	return sanitized, nil
}

func validateShareDTO(kind string, m map[string]any) (map[string]any, error) {
	switch kind {
	case "config", "serve":
		pathVal, ok := m["path"].(string)
		if !ok || strings.TrimSpace(pathVal) == "" {
			return nil, fmt.Errorf("missing share path")
		}
		if _, ok := m["running"].(bool); !ok {
			return nil, fmt.Errorf("missing share running flag")
		}
		out := map[string]any{
			"enabled":       boolField(m, "enabled"),
			"writable":      boolField(m, "writable"),
			"allowed_ips":   m["allowed_ips"],
			"allow_friends": boolFieldDefault(m, "allow_friends", true),
			"path":          pathVal,
			"share_name":    strField(m, "share_name"),
			"username":      strField(m, "username"),
			"running":       boolField(m, "running"),
		}
		for _, opt := range []string{"bind_vip", "error_code", "guidance", "updated_at"} {
			if s := strField(m, opt); s != "" {
				out[opt] = s
			}
		}
		return out, nil

	case "mount":
		if _, ok := m["mounted"].(bool); !ok {
			return nil, fmt.Errorf("missing mounted flag")
		}
		out := map[string]any{"mounted": boolField(m, "mounted")}
		for _, opt := range []string{"path", "vip", "share_name", "url", "backend", "error_code", "guidance"} {
			if s := strField(m, opt); s != "" {
				out[opt] = s
			}
		}
		return out, nil

	case "mounts":
		rawItems, exists := m["items"]
		items := make([]map[string]any, 0)
		if exists && rawItems != nil {
			slice, ok := rawItems.([]any)
			if !ok {
				return nil, fmt.Errorf("invalid mounts items")
			}
			for _, entry := range slice {
				em, ok := entry.(map[string]any)
				if !ok {
					continue
				}
				item := map[string]any{
					"vip":        strField(em, "vip"),
					"share_name": strField(em, "share_name"),
					"path":       strField(em, "path"),
					"url":        strField(em, "url"),
					"backend":    strField(em, "backend"),
					"mounted":    boolFieldDefault(em, "mounted", true),
				}
				items = append(items, item)
			}
		}
		return map[string]any{"items": items}, nil

	case "unmount":
		if _, ok := m["unmounted"].(bool); !ok {
			return nil, fmt.Errorf("missing unmounted flag")
		}
		out := map[string]any{"unmounted": boolField(m, "unmounted")}
		if cleaned, ok := m["cleaned"].(bool); ok {
			out["cleaned"] = cleaned
		}
		for _, opt := range []string{"vip", "share_name", "path", "error_code", "guidance"} {
			if s := strField(m, opt); s != "" {
				out[opt] = s
			}
		}
		return out, nil

	case "open":
		opened, ok := m["opened"].(bool)
		if !ok {
			return nil, fmt.Errorf("missing opened flag")
		}
		out := map[string]any{"opened": opened}
		if lr, ok := m["launch_requested"].(bool); ok && lr {
			out["launch_requested"] = true
		}
		if p := strField(m, "path"); p != "" {
			out["path"] = p
		}
		return out, nil
	}
	return nil, fmt.Errorf("unknown share payload kind")
}

func boolField(m map[string]any, key string) bool {
	v, _ := m[key].(bool)
	return v
}

func boolFieldDefault(m map[string]any, key string, def bool) bool {
	if v, ok := m[key].(bool); ok {
		return v
	}
	return def
}

func strField(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return strings.TrimSpace(v)
}

func writeShareOpsError(w http.ResponseWriter, kind string, out any, fallbackCode, fallbackMsg string) {
	reason := fallbackCode
	msg := fallbackMsg
	guidance := ""
	retryable := false
	var safeData map[string]any
	if parsed, err := unwrapShareOpsOutput(out); err == nil {
		if c := strField(parsed, "error_code"); c != "" {
			reason = c
		}
		if m := strField(parsed, "message"); m != "" {
			msg = m
		}
		if g := strField(parsed, "guidance"); g != "" {
			guidance = g
		}
		if r, ok := parsed["retryable"].(bool); ok {
			retryable = r
		}
		if kind == "config" || kind == "serve" {
			if validated, verr := validateShareDTO(kind, parsed); verr == nil {
				safeData = validated
			}
		}
	}
	resp := map[string]any{
		"success":     false,
		"reason_code": reason,
		"error_code":  reason,
		"message":     msg,
		"retryable":   retryable,
	}
	if guidance != "" {
		resp["guidance"] = guidance
	}
	if safeData != nil {
		resp["data"] = safeData
	}
	writeJSON(w, http.StatusUnprocessableEntity, resp)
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

func (s *Server) shareReporter() func(bool, bool, string) error {
	if s.CaptureShareStatus != nil {
		return s.CaptureShareStatus()
	}
	return s.ShareStatusWriteback
}
func notifyShareStatus(cb func(bool, bool, string) error, validated map[string]any) {
	if cb == nil || validated == nil {
		return
	}
	running := boolField(validated, "running")
	allowFriends := boolFieldDefault(validated, "allow_friends", true)
	shareName := strField(validated, "share_name")
	go func() {
		_ = cb(running, allowFriends, shareName)
	}()
}

func (s *Server) readLocalShareConfig() ShareLocalConfig {
	home, _ := os.UserHomeDir()
	defaultPath := filepath.Join(home, "Documents", "MyNet", "Share")
	if strings.TrimSpace(home) == "" {
		defaultPath = "~/Documents/MyNet/Share"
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
			out, err := s.Ops([]string{"share", "status"})
			if err != nil {
				writeShareOpsError(w, "config", out, "SHARE_STATUS_FAILED", "获取共享目录状态失败")
				return
			}
			parsed, perr := unwrapShareOpsOutput(out)
			if perr != nil {
				writeShareOpsError(w, "config", nil, "SHARE_INVALID_OUTPUT", "共享目录状态返回格式异常")
				return
			}
			validated, verr := validateShareDTO("config", parsed)
			if verr != nil {
				writeShareOpsError(w, "config", nil, "SHARE_INVALID_OUTPUT", "共享目录状态缺少必要字段")
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": validated})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": s.readLocalShareConfig()})

	case http.MethodPut, http.MethodPost:
		var body struct {
			Writable     *bool     `json:"writable"`
			AllowedIPs   *[]string `json:"allowed_ips"`
			Path         *string   `json:"path"`
			ShareName    *string   `json:"share_name"`
			Enabled      *bool     `json:"enabled"`
			AllowFriends *bool     `json:"allow_friends"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "invalid json"})
			return
		}
		argv := []string{"share", "config"}
		if body.Writable != nil {
			argv = append(argv, "--writable", fmt.Sprint(*body.Writable))
		}
		if body.AllowedIPs != nil {
			for _, ip := range *body.AllowedIPs {
				a := net.ParseIP(ip)
				if a == nil || a.To4() == nil || a.String() != ip || !a.IsGlobalUnicast() {
					writeJSON(w, 400, map[string]any{"success": false, "message": "请输入单个有效 IPv4 地址"})
					return
				}
			}
			argv = append(argv, "--allowed-ips", strings.Join(*body.AllowedIPs, ","))
		}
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
			reportShare := s.shareReporter()
			out, err := s.Ops(argv)
			if err != nil {
				writeShareOpsError(w, "config", out, "SHARE_CONFIG_FAILED", "保存共享目录配置失败")
				return
			}
			parsed, perr := unwrapShareOpsOutput(out)
			if perr != nil {
				writeShareOpsError(w, "config", nil, "SHARE_INVALID_OUTPUT", "共享目录配置返回格式异常")
				return
			}
			validated, verr := validateShareDTO("config", parsed)
			if verr != nil {
				writeShareOpsError(w, "config", nil, "SHARE_INVALID_OUTPUT", "共享目录配置缺少必要字段")
				return
			}
			notifyShareStatus(reportShare, validated)
			writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": validated})
			return
		}
		// 仅用于无 Ops 的单测兜底
		cfg := s.readLocalShareConfig()
		if body.Writable != nil {
			cfg.Writable = *body.Writable
		}
		if body.AllowedIPs != nil {
			cfg.AllowedIPs = *body.AllowedIPs
		}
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
	reportShare := s.shareReporter()
	out, err := s.Ops(argv)
	if err != nil {
		writeShareOpsError(w, "serve", out, "SHARE_SERVE_FAILED", "操作共享服务失败")
		return
	}
	parsed, perr := unwrapShareOpsOutput(out)
	if perr != nil {
		writeShareOpsError(w, "serve", nil, "SHARE_INVALID_OUTPUT", "共享服务返回格式异常")
		return
	}
	validated, verr := validateShareDTO("serve", parsed)
	if verr != nil {
		writeShareOpsError(w, "serve", nil, "SHARE_INVALID_OUTPUT", "共享服务返回缺少必要字段")
		return
	}
	notifyShareStatus(reportShare, validated)
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": validated})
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
	if s.Ops == nil && s.ExecStdin == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "message": "executor unavailable"})
		return
	}
	argv := []string{"share", "mount", "--vip", vip}
	if strings.TrimSpace(body.ShareName) != "" {
		argv = append(argv, "--share", strings.TrimSpace(body.ShareName))
	}
	username := strings.TrimSpace(body.Username)
	if strings.EqualFold(username, "mynetshare") && body.Password == "" {
		username = ""
	}
	var (
		out any
		err error
	)
	if body.Password != "" {
		if s.ExecStdin == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "message": "stdin executor unavailable"})
			return
		}
		credsRaw, _ := json.Marshal(map[string]string{
			"username": username,
			"password": body.Password,
		})
		argv = append(argv, "--creds-stdin")
		out, err = s.ExecStdin(argv, string(credsRaw))
	} else {
		if s.Ops == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "message": "executor unavailable"})
			return
		}
		if username != "" {
			argv = append(argv, "--user", username)
		}
		out, err = s.Ops(argv)
	}
	if err != nil {
		writeShareOpsError(w, "mount", out, "SHARE_MOUNT_FAILED", "挂载共享目录失败")
		return
	}
	parsed, perr := unwrapShareOpsOutput(out)
	if perr != nil {
		writeShareOpsError(w, "mount", nil, "SHARE_INVALID_OUTPUT", "挂载结果返回格式异常")
		return
	}
	validated, verr := validateShareDTO("mount", parsed)
	if verr != nil {
		writeShareOpsError(w, "mount", nil, "SHARE_INVALID_OUTPUT", "挂载结果缺少必要字段")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": validated})
}

func (s *Server) handleShareMounts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "GET only"})
		return
	}
	if s.Ops == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "message": "executor unavailable"})
		return
	}
	out, err := s.Ops([]string{"share", "mounts"})
	if err != nil {
		writeShareOpsError(w, "mounts", out, "SHARE_MOUNTS_FAILED", "获取已挂载共享列表失败")
		return
	}
	parsed, perr := unwrapShareOpsOutput(out)
	if perr != nil {
		writeShareOpsError(w, "mounts", nil, "SHARE_INVALID_OUTPUT", "已挂载共享列表返回格式异常")
		return
	}
	validated, verr := validateShareDTO("mounts", parsed)
	if verr != nil {
		writeShareOpsError(w, "mounts", nil, "SHARE_INVALID_OUTPUT", "已挂载共享列表缺少必要字段")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": validated})
}

func (s *Server) handleShareUnmount(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "POST only"})
		return
	}
	var body struct {
		VIP       string `json:"vip"`
		ShareName string `json:"share_name"`
		Path      string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "invalid json"})
		return
	}
	vip := strings.TrimSpace(body.VIP)
	shareName := strings.TrimSpace(body.ShareName)
	mountPath := strings.TrimSpace(body.Path)
	if vip == "" && mountPath == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "vip or path is required"})
		return
	}
	if vip != "" && net.ParseIP(vip) == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "invalid overlay vip"})
		return
	}
	if s.Ops == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"success": false, "message": "executor unavailable"})
		return
	}
	argv := []string{"share", "unmount"}
	if vip != "" {
		argv = append(argv, "--vip", vip)
	}
	if shareName != "" {
		argv = append(argv, "--share", shareName)
	}
	if mountPath != "" {
		argv = append(argv, "--path", mountPath)
	}
	out, err := s.Ops(argv)
	if err != nil {
		writeShareOpsError(w, "unmount", out, "SHARE_UNMOUNT_FAILED", "推出共享目录失败")
		return
	}
	parsed, perr := unwrapShareOpsOutput(out)
	if perr != nil {
		writeShareOpsError(w, "unmount", nil, "SHARE_INVALID_OUTPUT", "推出结果返回格式异常")
		return
	}
	validated, verr := validateShareDTO("unmount", parsed)
	if verr != nil {
		writeShareOpsError(w, "unmount", nil, "SHARE_INVALID_OUTPUT", "推出结果缺少必要字段")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": validated})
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
		writeShareOpsError(w, "open", out, "SHARE_OPEN_FAILED", "打开共享目录失败")
		return
	}
	parsed, perr := unwrapShareOpsOutput(out)
	if perr != nil {
		writeShareOpsError(w, "open", nil, "SHARE_INVALID_OUTPUT", "打开目录返回格式异常")
		return
	}
	validated, verr := validateShareDTO("open", parsed)
	if verr != nil {
		writeShareOpsError(w, "open", nil, "SHARE_INVALID_OUTPUT", "打开目录返回缺少必要字段")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": validated})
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
