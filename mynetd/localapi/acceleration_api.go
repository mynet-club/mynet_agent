package localapi

import (
	"context"
	"encoding/json"
	"hash/maphash"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

const desktopAccelerationUnsupported = "DESKTOP_FIELD_UNSUPPORTED"

func (s *Server) registerAccelerationRoutes() {
	s.mux.HandleFunc("/api/v1/acceleration", s.withConfigMutation(s.handleAcceleration))
	s.mux.HandleFunc("/api/v1/acceleration/apply", s.withConfigMutation(s.handleAccelerationApply))
	s.mux.HandleFunc("/api/v1/acceleration/restart", s.withConfigMutation(s.handleAccelerationRestart))
	s.mux.HandleFunc("/api/v1/acceleration/install", s.withConfigMutation(s.handleAccelerationInstall))
	s.mux.HandleFunc("/api/v1/acceleration/status", getOnly(s.handleAccelerationStatus))
	s.mux.HandleFunc("/api/v1/acceleration/devices", getOnly(s.handleAccelerationDevices))
	s.mux.HandleFunc("/api/v1/acceleration/device", s.withConfigMutation(s.handleAccelerationDeviceSelect))
	s.mux.HandleFunc("/api/v1/acceleration/domains", getOnly(s.handleAccelerationDomains))
	s.mux.HandleFunc("/api/v1/acceleration/blocked", s.withConfigMutation(s.handleAccelerationBlocked))
	s.mux.HandleFunc("/api/v1/acceleration/domains/refresh", s.withConfigMutation(s.handleAccelerationDomainsRefresh))
}

// handleAccelerationDomains —— 云端基线 + 本机叠加（事实，只读）。
// 基线清单经执行器读；本机自定义域名来自桌面配置投影。
func (s *Server) handleAccelerationDomains(w http.ResponseWriter, r *http.Request) {
	writeAccelerationDomains(w, s)
}

// handleAccelerationDomainsRefresh —— 手动拉取云端清单。下载在执行器（B2）。
func (s *Server) handleAccelerationDomainsRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "POST only"})
		return
	}
	if s.Ops == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "reason_code": "EXECUTOR_UNAVAILABLE", "message": "本机执行器不可用"})
		return
	}
	if _, err := s.Ops([]string{"proxy", "dns-hook", "domains", "refresh"}); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"success": false, "reason_code": "DOMAIN_REFRESH_FAILED", "retryable": true, "message": err.Error()})
		return
	}
	writeAccelerationDomains(w, s)
}

func writeAccelerationDomains(w http.ResponseWriter, s *Server) {
	cloud := []string{}
	cloudDirect := []string{}
	version := ""
	if s.Ops != nil {
		if data, err := s.opsJSON([]string{"proxy", "dns-hook", "domains", "status"}); err == nil {
			if arr, ok := data["proxied"].([]any); ok {
				cloud = cloud[:0]
				for _, item := range arr {
					if str, _ := item.(string); str != "" {
						cloud = append(cloud, str)
					}
				}
			}
			if arr, ok := data["direct"].([]any); ok {
				cloudDirect = cloudDirect[:0]
				for _, item := range arr {
					if str, _ := item.(string); str != "" {
						cloudDirect = append(cloudDirect, str)
					}
				}
			}
			if v, _ := data["version"].(string); v != "" {
				version = v
			}
		}
	}
	custom := []string{}
	if st, _, err := s.loadProxyState(); err == nil {
		if st.Desktop != nil && st.Desktop.CustomDomains != nil {
			custom = append([]string{}, st.Desktop.CustomDomains...)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"data": map[string]any{
			"cloud_domains":   cloud,
			"custom_domains":  custom,
			"cloud_direct":    cloudDirect,
			"custom_blocked":  readCustomBlocked(),
			"blocked_enabled": readBlockedEnabled(),
			"blocked_count":   readBlockedCount(),
			"version":         version,
		},
	})
}

// 拦截名单：dns_adblock.json 的 block/allow（本机自定义）。
func adblockConfigPath() string {
	home := os.Getenv("MYNET_HOME")
	if home == "" {
		home = "."
	}
	return filepath.Join(home, "conf", "local", "dns_adblock.json")
}

type adblockConfigFile struct {
	Enabled *bool    `json:"enabled,omitempty"`
	Block   []string `json:"block,omitempty"`
	Allow   []string `json:"allow,omitempty"`
}

func readAdblockConfig() adblockConfigFile {
	var c adblockConfigFile
	raw, err := os.ReadFile(adblockConfigPath())
	if err != nil {
		return c
	}
	_ = json.Unmarshal(raw, &c)
	return c
}

func readCustomBlocked() []string {
	c := readAdblockConfig()
	if c.Block == nil {
		return []string{}
	}
	return c.Block
}

func readBlockedCount() int {
	// 云端广告/恶意基线规模（dns_block_baseline）；失败时 0，不挡 UI。
	home := os.Getenv("MYNET_HOME")
	if home == "" {
		home = "."
	}
	raw, err := os.ReadFile(filepath.Join(home, "conf", "local", "dns_block_baseline.json"))
	if err != nil {
		return 0
	}
	var b struct {
		Ads     []string `json:"ads"`
		Malware []string `json:"malware"`
	}
	if json.Unmarshal(raw, &b) != nil {
		return 0
	}
	return len(b.Ads) + len(b.Malware)
}

func readBlockedEnabled() bool {
	c := readAdblockConfig()
	return c.Enabled == nil || *c.Enabled
}

// handleAccelerationBlocked —— PUT 本机拦截名单（写 dns_adblock.json.block）。
func (s *Server) handleAccelerationBlocked(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "PUT only"})
		return
	}
	var body struct {
		Domains []string `json:"domains"`
		Enabled *bool    `json:"enabled,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "bad json"})
		return
	}
	c := readAdblockConfig()
	seen := map[string]bool{}
	out := make([]string, 0, len(body.Domains))
	for _, d := range body.Domains {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimSuffix(d, ".")
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	c.Block = out
	if body.Enabled != nil {
		c.Enabled = body.Enabled
	}
	raw, err := json.Marshal(c)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "message": err.Error()})
		return
	}
	p := adblockConfigPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "message": err.Error()})
		return
	}
	if err := os.WriteFile(p+".tmp", raw, 0o600); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "message": err.Error()})
		return
	}
	if err := os.Rename(p+".tmp", p); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"data":    map[string]any{"custom_blocked": out, "blocked_enabled": readBlockedEnabled()},
	})
}

// handleAccelerationInstall prepares the local PC runtime. The hook is part of
// the mynet binary, so installation means selecting pc mode and validating that
// the platform-owned runtime can be configured; it does not start DNS takeover.
func (s *Server) handleAccelerationInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "POST only"})
		return
	}
	if _, ok := s.requireAccelerationAllowed(w, r, "开启 AI 加速"); !ok {
		return
	}
	if s.Ops == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "reason_code": "EXECUTOR_UNAVAILABLE", "message": "本机执行器不可用"})
		return
	}
	if _, err := s.Ops([]string{"config", "form", "pc"}); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"success": false, "reason_code": "PC_RUNTIME_UNAVAILABLE", "retryable": false, "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"runtime": "pc", "installed": true}})
}

func (s *Server) handleAcceleration(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.writeAcceleration(w, http.StatusOK)
		return
	}
	if r.Method != http.MethodPut {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "GET|PUT only"})
		return
	}
	if s.BeginLegacyGatewayWrite != nil {
		release, err := s.BeginLegacyGatewayWrite()
		if err != nil {
			writeJSON(w, 409, map[string]any{"success": false, "message": err.Error()})
			return
		}
		defer release()
	}
	var cfg domain.DesktopAccelerationConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "bad json"})
		return
	}
	domains, err := domain.NormalizeDesktopDomains(cfg.CustomDomains)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "reason_code": "INVALID_DOMAIN", "message": err.Error()})
		return
	}
	cfg.CustomDomains = domains
	cfg.DNSSources = normalizeDesktopSources(cfg.DNSSources)
	cfg.CustomDNS = normalizeDesktopDNS(cfg.CustomDNS)
	// 加速/DNS 分离：开 DNS 必开加速；加速可不开 DNS
	if err := cfg.ValidateDNSSplit(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "reason_code": "DNS_REQUIRES_ACCEL", "message": err.Error()})
		return
	}
	if cfg.DNSEnabled && len(cfg.DNSSources) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "reason_code": "NO_DNS_SOURCE", "message": "DNS 开启时至少保留一个有值的解析源"})
		return
	}
	st, dir, err := s.loadProxyState()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "message": err.Error()})
		return
	}
	if cfg.Enabled && cfg.GlobalMode {
		if s.Ops == nil {
			writeJSON(w, 503, map[string]any{"success": false, "message": "无法检查 PC 路由"})
			return
		}
		if _, err := s.Ops([]string{"proxy", "check-global"}); err != nil {
			writeJSON(w, 409, map[string]any{"success": false, "message": err.Error()})
			return
		}
	}
	st.Desktop = &cfg
	p := domain.ProxyPolicy{Enabled: cfg.Enabled, LocalOnly: true, Role: domain.ProxyRoleClient, Region: domain.ProxyRegionDomestic, Policy: domain.ProxyPolicyWhitelist, DomainRules: &domain.ProxyDomainRules{CustomDomains: domains}}
	if st.Local != nil {
		p = st.Local.Policy
		p.Enabled, p.LocalOnly, p.Role = cfg.Enabled, true, domain.ProxyRoleClient
		if p.DomainRules == nil {
			p.DomainRules = &domain.ProxyDomainRules{}
		}
		p.DomainRules.CustomDomains = domains
	}
	if err := st.ApplyLocal(p, time.Now()); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": err.Error()})
		return
	}
	if err := s.saveProxyState(dir, st); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": cfg})
}

func (s *Server) handleAccelerationApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "POST only"})
		return
	}
	if s.BeginLegacyGatewayWrite != nil {
		release, err := s.BeginLegacyGatewayWrite()
		if err != nil {
			writeJSON(w, 409, map[string]any{"success": false, "message": err.Error()})
			return
		}
		defer release()
	}
	st, dir, err := s.loadProxyState()
	if err != nil || st.Desktop == nil {
		writeJSON(w, http.StatusConflict, map[string]any{"success": false, "reason_code": "NOT_CONFIGURED", "message": "桌面加速尚未配置"})
		return
	}
	if st.Desktop.Enabled {
		if _, ok := s.requireAccelerationAllowed(w, r, "开启 AI 加速"); !ok {
			return
		}
	}
	if st.Desktop.Enabled && !s.syncDesktopExits(w, st) {
		return
	}
	if s.Ops != nil {
		wanted := st.Desktop.Enabled && (st.Desktop.DNSEnabled || st.Desktop.GlobalMode)
		if err := s.applyDesktopHook(wanted, st.Desktop.GlobalMode && !st.Desktop.DNSEnabled, st.Desktop.Enabled); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"success": false, "reason_code": "DNS_HOOK_APPLY_FAILED", "retryable": true, "message": err.Error()})
			return
		}
	}
	// Always stop the hook before attempting a driver refresh on disable.
	if !st.Desktop.Enabled && !s.syncDesktopExits(w, st) {
		return
	}
	_ = dir
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": st.Desktop})
}

// handleAccelerationRestart —— 纯本地重启/恢复已开启的桌面 AI 加速，不依赖云端权限校验。
//
// 当 dns-hook 僵死、被外部覆盖、跑在旧 generation 或因本机加速自身异常导致无法访问云端时，
// 允许用户直接重启本机加速或停止加速，避免控制面依赖数据面造成自锁。
func (s *Server) handleAccelerationRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "POST only"})
		return
	}
	if s.BeginLegacyGatewayWrite != nil {
		release, err := s.BeginLegacyGatewayWrite()
		if err != nil {
			writeJSON(w, 409, map[string]any{"success": false, "message": err.Error()})
			return
		}
		defer release()
	}
	st, _, err := s.loadProxyState()
	if err != nil || st.Desktop == nil || !st.Desktop.Enabled {
		writeJSON(w, http.StatusConflict, map[string]any{
			"success":     false,
			"reason_code": "NOT_ENABLED",
			"message":     "桌面加速未开启，无法重启",
		})
		return
	}
	if !s.syncDesktopExits(w, st) {
		return
	}
	if s.Ops != nil {
		wanted := st.Desktop.DNSEnabled || st.Desktop.GlobalMode
		if err := s.restartDesktopHook(wanted); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{
				"success":     false,
				"reason_code": "DNS_HOOK_RESTART_FAILED",
				"retryable":   true,
				"message":     err.Error(),
			})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": st.Desktop})
}

// Process-local change marker for tray cache invalidation.
var accelerationSessionSeed = maphash.MakeSeed()

func accelerationSession(cred *mcpCredential) string {
	return strconv.FormatUint(maphash.String(accelerationSessionSeed, cred.UserID+"\x00"+cred.TenantID+"\x00"+cred.Token), 16)
}

func (s *Server) handleAccelerationStatus(w http.ResponseWriter, r *http.Request) {
	st, _, err := s.loadProxyState()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "message": err.Error()})
		return
	}
	cred := s.activeCloudCredential()
	data := map[string]any{
		"config":              st.Desktop,
		"cloud_logged_in":     cred != nil,
		"active_exit_node_id": activeAccelerationExitNodeID(st, nil),
	}
	if cred != nil {
		data["cloud_session_revision"] = accelerationSession(cred)
	}
	if s.Ops != nil {
		out, opErr := s.readOps([]string{"proxy", "dns-hook", "status"})
		if opErr != nil {
			data["runtime"] = map[string]any{"state": "unknown", "message": opErr.Error()}
		} else if envelope, ok := out.(map[string]any); ok {
			stdout, _ := envelope["stdout"].(string)
			runtime := parseDesktopHookStatus(stdout)
			// 出口探测优先用 mynetd 内存态；无注入时才看 stdout 行。
			if s.ExitProbe != nil {
				if probe := s.ExitProbe(); probe != nil {
					runtime["exit_probe"] = probe
				}
			}
			data["runtime"] = runtime
			data["active_exit_node_id"] = activeAccelerationExitNodeID(st, runtime)
		}
	} else if s.ExitProbe != nil {
		if probe := s.ExitProbe(); probe != nil {
			runtime := map[string]any{"exit_probe": probe}
			data["runtime"] = runtime
			data["active_exit_node_id"] = activeAccelerationExitNodeID(st, runtime)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": data})
}

var desktopHookStatusPattern = regexp.MustCompile(`dns-hook: pid=(\d+) alive=(true|false) wanted=(true|false) state=([^ ]+) active=(true|false) listen_default=([^ ]+) pins=(\d+) domains=(\d+) routes=(\d+)`)

func parseDesktopHookStatus(stdout string) map[string]any {
	result := map[string]any{"state": "unknown", "raw": ""}
	lines := strings.Split(stdout, "\n")
	if len(lines) > 0 {
		result["raw"] = strings.TrimSpace(lines[0])
	}
	m := desktopHookStatusPattern.FindStringSubmatch(stdout)
	if len(m) != 10 {
		return result
	}
	result["pid"] = parseStatusInt(m[1])
	result["alive"] = m[2] == "true"
	result["wanted"] = m[3] == "true"
	result["state"] = m[4]
	result["active"] = m[5] == "true"
	result["listen"] = m[6]
	result["pins"] = parseStatusInt(m[7])
	result["domains"] = parseStatusInt(m[8])
	result["routes"] = parseStatusInt(m[9])
	if probe := parseExitProbeLine(stdout); probe != nil {
		result["exit_probe"] = probe
	}
	return result
}

// parseExitProbeLine 解析 `exit_probe: key=value …` 一行；无该行返回 nil。
// 字段顺序不固定，按空白切 token 再拆 key=value。
func parseExitProbeLine(stdout string) map[string]any {
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "exit_probe:") {
			continue
		}
		probe := map[string]any{}
		for _, tok := range strings.Fields(strings.TrimPrefix(line, "exit_probe:")) {
			k, v, ok := strings.Cut(tok, "=")
			if !ok {
				continue
			}
			switch k {
			case "node":
				if v != "" {
					probe["node_id"] = v
				}
			case "target":
				if v != "" {
					probe["target"] = v
				}
			case "driver":
				if v != "" {
					probe["driver"] = v
				}
			case "method":
				if v != "" {
					probe["method"] = v
				}
			case "link":
				if v != "" {
					probe["link"] = v
				}
			case "reachable":
				probe["reachable"] = v == "true"
			case "recovering":
				if v == "true" || v == "false" {
					probe["recovering"] = v == "true"
				}
			case "monitoring":
				probe["monitoring"] = v == "true"
			case "rtt_ms":
				if f, err := strconv.ParseFloat(v, 64); err == nil {
					probe["rtt_ms"] = f
				}
			case "age_ms":
				if n, err := strconv.ParseInt(v, 10, 64); err == nil {
					probe["age_ms"] = n
				}
			case "pc_order":
				if n := parseStatusInt(v); n >= 1 && n <= 3 {
					probe["pc_order"] = n
				}
			case "fails":
				probe["fails"] = parseStatusInt(v)
			}
		}
		if _, ok := probe["reachable"]; ok {
			return probe
		}
	}
	return nil
}

func parseStatusInt(raw string) int {
	n, _ := strconv.Atoi(raw)
	return n
}

func (s *Server) writeAcceleration(w http.ResponseWriter, code int) {
	st, _, err := s.loadProxyState()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "message": err.Error()})
		return
	}
	cfg := st.Desktop
	if cfg == nil {
		cfg = migrateDesktopConfig(st)
	}
	writeJSON(w, code, map[string]any{"success": true, "data": cfg})
}

func migrateDesktopConfig(st *domain.ProxyIntentState) *domain.DesktopAccelerationConfig {
	cfg := &domain.DesktopAccelerationConfig{
		DNSSources: []string{domain.DesktopDNSTenant, domain.DesktopDNSPeer, domain.DesktopDNSCleanPublic},
	}
	if st == nil || st.Local == nil {
		return cfg
	}
	cfg.Enabled = st.Local.Policy.Enabled
	// PC 加速 = dns-hook；迁移时 DNS 开关跟随加速，避免 dns_enabled 永远 false。
	cfg.DNSEnabled = cfg.Enabled
	if rules := st.Local.Policy.DomainRules; rules != nil {
		cfg.CustomDomains, _ = domain.NormalizeDesktopDomains(rules.CustomDomains)
	}
	return cfg
}

func (s *Server) applyDesktopHook(wanted, routesOnly, enabled bool) error {
	current, wasRoutesOnly := false, false
	if out, err := s.Ops([]string{"proxy", "dns-hook", "status"}); err == nil {
		if envelope, ok := out.(map[string]any); ok {
			stdout, _ := envelope["stdout"].(string)
			wasRoutesOnly = strings.Contains(stdout, "routes_only=true")
			current = wasRoutesOnly || strings.Contains(stdout, "alive=true") || strings.Contains(stdout, "state=running") || strings.Contains(stdout, "active=true")
		}
	}
	if current && wanted && wasRoutesOnly != routesOnly {
		if _, err := s.Ops([]string{"proxy", "dns-hook", "stop", "--preserve-intent"}); err != nil {
			return err
		}
		current = false
	}
	if current == wanted {
		return nil
	}
	command := []string{"proxy", "dns-hook", "stop"}
	if wasRoutesOnly && enabled {
		command = append(command, "--preserve-intent")
	}
	if wanted {
		command = []string{"proxy", "dns-hook", "start"}
	}
	_, err := s.Ops(command)
	return err
}

func (s *Server) restartDesktopHook(wanted bool) error {
	current := false
	if out, err := s.Ops([]string{"proxy", "dns-hook", "status"}); err == nil {
		if envelope, ok := out.(map[string]any); ok {
			stdout, _ := envelope["stdout"].(string)
			current = strings.Contains(stdout, "routes_only=true") ||
				strings.Contains(stdout, "alive=true") ||
				strings.Contains(stdout, "state=running") ||
				strings.Contains(stdout, "active=true")
		}
	}
	if current {
		if _, err := s.Ops([]string{"proxy", "dns-hook", "stop", "--preserve-intent"}); err != nil {
			return err
		}
	}
	if !wanted {
		return nil
	}
	_, err := s.Ops([]string{"proxy", "dns-hook", "start"})
	return err
}

func normalizeDesktopSources(in []string) []string {
	allowed := map[string]bool{domain.DesktopDNSCustom: true, domain.DesktopDNSTenant: true, domain.DesktopDNSPeer: true, domain.DesktopDNSCleanPublic: true}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		name := strings.TrimSpace(raw)
		if allowed[name] && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

func normalizeDesktopDNS(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		value := strings.TrimSpace(raw)
		if value != "" && !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}

// activeCloudCredential 返回当前本机有效的云端登录凭证（无凭证或 token 为空返回 nil）。
func (s *Server) activeCloudCredential() *mcpCredential {
	st := readMCPCredential()
	if st.Cred == nil || strings.TrimSpace(st.Cred.Token) == "" {
		return nil
	}
	return st.Cred
}

// localConsumerNodeID 尽最大努力从本机状态解析当前消费端 node_id（供权威接口排除自身及评估路由连通）。
func (s *Server) localConsumerNodeID() string {
	if s.Ops == nil {
		return ""
	}
	data, err := s.opsJSON([]string{"node-status", "--json"})
	if err != nil || data == nil {
		return ""
	}
	for _, k := range []string{"node_id", "id"} {
		switch v := data[k].(type) {
		case string:
			if id := strings.TrimSpace(v); id != "" && id != "0" {
				return id
			}
		case float64:
			if v > 0 {
				return strconv.FormatInt(int64(v), 10)
			}
		}
	}
	return ""
}

func activeAccelerationExitNodeID(st *domain.ProxyIntentState, runtime map[string]any) string {
	if runtime["active"] != true || st == nil || st.Desktop == nil || !st.Desktop.Enabled {
		return ""
	}
	probe, _ := runtime["exit_probe"].(map[string]any)
	if probe["reachable"] != true || probe["monitoring"] == false {
		return ""
	}
	id, _ := probe["node_id"].(string)
	if st.Local != nil && len(st.Local.Policy.Exits) > 0 {
		for _, e := range domain.RuntimeExits(st.Local.Policy.Exits, true) {
			if e.NodeID == id {
				return id
			}
		}
		return ""
	}
	return id
}

// Sync the driver even when the DNS hook is already running.
func (s *Server) syncDesktopExits(w http.ResponseWriter, st *domain.ProxyIntentState) bool {
	if st.Local == nil || s.ProxySyncPlugin == nil {
		return true
	}
	err := s.ProxySyncPlugin(&st.Local.Policy)
	if err == nil && s.Ops != nil && (len(st.Local.Policy.Exits) > 0 || s.ProxyPluginExits != nil) {
		_, err = s.Ops([]string{"proxy", "sync-exits"})
	}
	if err != nil {
		writeJSON(w, 502, map[string]any{"success": false, "message": "配置已保存，出口同步失败：" + err.Error()})
		return false
	}
	return true
}

// handleAccelerationDevices —— 代理转发云端权威 GET /api/v1/acceleration/devices。
//
// 严格遵守 MyNet 四层架构：不在 agent/localapi/tray 侧重复实现加速设备筛选规则，
// 仅在确认已登录云端账号后将 mynet_api 权威列表原样透传给托盘与本机调用方。
func (s *Server) handleAccelerationDevices(w http.ResponseWriter, r *http.Request) {
	cred := s.activeCloudCredential()
	if cred == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"success":     false,
			"need_login":  true,
			"reason_code": "CLOUD_LOGIN_REQUIRED",
			"message":     "请先登录云端账号后再使用 AI 加速",
		})
		return
	}

	q := url.Values{}
	consumerNodeID := strings.TrimSpace(r.URL.Query().Get("consumer_node_id"))
	if consumerNodeID == "" {
		consumerNodeID = s.localConsumerNodeID()
	}
	if consumerNodeID != "" {
		q.Set("consumer_node_id", consumerNodeID)
	}
	includeOffline := strings.TrimSpace(r.URL.Query().Get("include_offline"))
	if includeOffline == "" {
		includeOffline = "1"
	}
	q.Set("include_offline", includeOffline)

	backPath := "/api/v1/acceleration/devices"
	if enc := q.Encode(); enc != "" {
		backPath += "?" + enc
	}

	raw, code, err := s.readAccelerationDevices(r.Context(), cred, backPath, w.Header())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"success": false,
			"message": "获取云端加速设备列表失败: " + err.Error(),
		})
		return
	}
	if code <= 0 {
		code = http.StatusBadGateway
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(raw)
}

type authoritativeAccelCapability struct {
	EffectiveEnabled bool   `json:"effective_enabled"`
	BlockedBy        string `json:"blocked_by"`
	BlockedReason    string `json:"blocked_reason"`
}

type authoritativeAccelDevice struct {
	NodeID            string `json:"node_id"`
	NodeName          string `json:"node_name"`
	Bound             *bool  `json:"bound"`
	Selectable        bool   `json:"selectable"`
	UnavailableReason string `json:"unavailable_reason"`
}

type authoritativeAccelResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
	Data    struct {
		Capability authoritativeAccelCapability `json:"capability"`
		Devices    []authoritativeAccelDevice   `json:"devices"`
	} `json:"data"`
}

func (s *Server) fetchAuthoritativeAcceleration(ctx context.Context, cred *mcpCredential, consumerNodeID, includeOffline string) ([]byte, int, *authoritativeAccelResponse, error) {
	q := url.Values{}
	if consumerNodeID == "" {
		consumerNodeID = s.localConsumerNodeID()
	}
	if consumerNodeID != "" {
		q.Set("consumer_node_id", consumerNodeID)
	}
	if includeOffline == "" {
		includeOffline = "1"
	}
	q.Set("include_offline", includeOffline)

	backPath := "/api/v1/acceleration/devices"
	if enc := q.Encode(); enc != "" {
		backPath += "?" + enc
	}
	raw, code, err := s.mcpCloudCall(ctx, cred, http.MethodGet, backPath, nil)
	if err != nil {
		return nil, http.StatusBadGateway, nil, err
	}
	if code <= 0 {
		code = http.StatusBadGateway
	}
	var parsed authoritativeAccelResponse
	if json.Unmarshal(raw, &parsed) != nil {
		return raw, code, nil, nil
	}
	return raw, code, &parsed, nil
}

// requireAccelerationAllowed 在 localapi 层统一强制校验云端登录与权威能力门控（fail-closed）。
func (s *Server) requireAccelerationAllowed(w http.ResponseWriter, r *http.Request, actionLabel string) (*authoritativeAccelResponse, bool) {
	return s.requireConsumerAcceleration(w, r, actionLabel, "")
}

func (s *Server) requireConsumerAcceleration(w http.ResponseWriter, r *http.Request, actionLabel, consumer string) (*authoritativeAccelResponse, bool) {
	cred := s.activeCloudCredential()
	if cred == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"success":     false,
			"need_login":  true,
			"reason_code": "CLOUD_LOGIN_REQUIRED",
			"message":     "请先登录云端账号后再" + actionLabel,
		})
		return nil, false
	}
	if consumer != "" {
		if current := s.localConsumerNodeID(); current != "" && current != consumer {
			writeJSON(w, http.StatusConflict, map[string]any{"success": false, "message": "当前设备已切换，请重新选择加速设备"})
			return nil, false
		}
	}
	_, code, parsed, err := s.fetchAuthoritativeAcceleration(r.Context(), cred, consumer, "1")
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"success":     false,
			"reason_code": "CAPABILITY_CHECK_FAILED",
			"message":     "校验云端 AI 加速权限失败: " + err.Error(),
		})
		return nil, false
	}
	if code == http.StatusUnauthorized {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"success":     false,
			"need_login":  true,
			"reason_code": "CLOUD_LOGIN_REQUIRED",
			"message":     "请先登录云端账号后再" + actionLabel,
		})
		return nil, false
	}
	if code != http.StatusOK || parsed == nil || !parsed.Success {
		msg := "无法校验云端 AI 加速权限，暂不允许操作"
		if parsed != nil && strings.TrimSpace(parsed.Message) != "" {
			msg = strings.TrimSpace(parsed.Message)
		}
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"success":     false,
			"reason_code": "CAPABILITY_CHECK_FAILED",
			"message":     msg,
		})
		return nil, false
	}
	if !parsed.Data.Capability.EffectiveEnabled {
		reason := strings.TrimSpace(parsed.Data.Capability.BlockedReason)
		if reason == "" {
			reason = "当前网络区未开启 AI 加速"
		}
		writeJSON(w, http.StatusForbidden, map[string]any{
			"success":     false,
			"reason_code": "CAPABILITY_BLOCKED",
			"message":     reason,
		})
		return nil, false
	}
	return parsed, true
}

// handleAccelerationDeviceSelect —— 托盘/本机快速切换首选加速设备。
//
// 要求已登录云端账号并通过云端权威 GET /api/v1/acceleration/devices 校验：
// capability.effective_enabled === true 且目标 node_id 存在且 selectable === true，
// 禁止任意 node_id 写入 policy.Exits 或触发 applyDesktopHook。
func (s *Server) handleAccelerationDeviceSelect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "POST only"})
		return
	}
	var body struct {
		NodeID   string `json:"node_id"`
		Consumer string `json:"consumer_node_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "bad json"})
		return
	}
	nodeID := strings.TrimSpace(body.NodeID)
	if nodeID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "reason_code": "INVALID_NODE_ID", "message": "加速设备 node_id 不能为空"})
		return
	}
	authResp, ok := s.requireConsumerAcceleration(w, r, "切换加速设备", strings.TrimSpace(body.Consumer))
	if !ok {
		return
	}
	var matched *authoritativeAccelDevice
	for i := range authResp.Data.Devices {
		if strings.TrimSpace(authResp.Data.Devices[i].NodeID) == nodeID {
			matched = &authResp.Data.Devices[i]
			break
		}
	}
	if matched == nil {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"success":     false,
			"reason_code": "DEVICE_NOT_AUTHORIZED",
			"message":     "目标加速设备不在当前用户的权威可用列表中",
		})
		return
	}
	if !matched.Selectable || (matched.Bound != nil && !*matched.Bound) {
		reason := strings.TrimSpace(matched.UnavailableReason)
		if reason == "" {
			reason = "目标加速设备当前不可选"
		}
		writeJSON(w, http.StatusForbidden, map[string]any{
			"success":     false,
			"reason_code": "DEVICE_NOT_SELECTABLE",
			"message":     reason,
		})
		return
	}

	st, dir, err := s.loadProxyState()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "message": err.Error()})
		return
	}
	var policy domain.ProxyPolicy
	if st.Local != nil {
		policy = st.Local.Policy
		if policy.Region == "" {
			policy.Region = domain.ProxyRegionDomestic
		}
		if policy.Policy == "" {
			policy.Policy = domain.ProxyPolicyWhitelist
		}
	} else {
		policy = domain.ProxyPolicy{
			Enabled:   st.Desktop != nil && st.Desktop.Enabled,
			LocalOnly: true,
			Role:      domain.ProxyRoleClient,
			Region:    domain.ProxyRegionDomestic,
			Policy:    domain.ProxyPolicyWhitelist,
		}
	}

	preferred := domain.ProxyExit{NodeID: nodeID, Enabled: true, Weight: 10, Order: 1}
	if len(policy.Exits) == 0 && s.ProxyPluginExits != nil {
		policy.Exits, _, err = s.ProxyPluginExits()
		if err != nil {
			writeJSON(w, 500, map[string]any{"success": false, "message": err.Error()})
			return
		}
	}
	var dormant []domain.ProxyExit
	for _, e := range policy.Exits {
		if e.NodeID == nodeID {
			preferred = e
			preferred.Enabled = true
			preferred.Order = 1
		} else if !e.Enabled {
			dormant = append(dormant, e)
		}
	}
	ordered := []domain.ProxyExit{preferred}
	for _, e := range domain.RuntimeExits(policy.Exits, false) {
		if e.NodeID == nodeID {
			continue
		}
		if len(ordered) >= 3 {
			e.Enabled = false
			dormant = append(dormant, e)
			continue
		}
		e.Order = len(ordered) + 1
		ordered = append(ordered, e)
	}
	ordered = append(ordered, dormant...)
	policy.Exits = ordered

	if err := st.ApplyLocal(policy, time.Now()); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": err.Error()})
		return
	}
	if err := s.saveProxyState(dir, st); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "message": err.Error()})
		return
	}
	if !s.syncDesktopExits(w, st) {
		return
	}
	if st.Desktop != nil && st.Desktop.Enabled && s.Ops != nil {
		wanted := st.Desktop.DNSEnabled || st.Desktop.GlobalMode
		if err := s.applyDesktopHook(wanted, st.Desktop.GlobalMode && !st.Desktop.DNSEnabled, st.Desktop.Enabled); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{
				"success":     false,
				"reason_code": "DNS_HOOK_APPLY_FAILED",
				"retryable":   true,
				"message":     err.Error(),
			})
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"data": map[string]any{
			"node_id": nodeID,
			"exits":   ordered,
		},
	})
}
