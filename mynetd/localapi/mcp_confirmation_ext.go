package localapi

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/shared"
)

const (
	assistantGrantHeader    = "X-MyNet-Assistant-Grant"
	assistantGrantTTL       = 5 * time.Minute
	maxOperationHistoryRows = 100
)

var domainLabelRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// issueAssistantBrowserGrant generates a short-lived HMAC-SHA256 grant for same-origin
// loopback WebUI sessions so browsers never receive the raw assistant operator token.
func issueAssistantBrowserGrant(assistantToken, cookieToken string, exp time.Time) string {
	if len(assistantToken) < minStrongTokenLen || len(cookieToken) < minStrongTokenLen {
		return ""
	}
	expStr := strconv.FormatInt(exp.UTC().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(assistantToken))
	mac.Write([]byte("webui-assistant-grant:"))
	mac.Write([]byte(cookieToken))
	mac.Write([]byte(":"))
	mac.Write([]byte(expStr))
	return expStr + "." + hex.EncodeToString(mac.Sum(nil))
}

func validAssistantBrowserGrant(assistantToken, cookieToken, grant string, now time.Time) bool {
	if len(assistantToken) < minStrongTokenLen || len(cookieToken) < minStrongTokenLen {
		return false
	}
	parts := strings.SplitN(strings.TrimSpace(grant), ".", 2)
	if len(parts) != 2 {
		return false
	}
	expUnix, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false
	}
	exp := time.Unix(expUnix, 0).UTC()
	if !now.UTC().Before(exp) || exp.Sub(now.UTC()) > assistantGrantTTL+time.Minute {
		return false
	}
	expected := issueAssistantBrowserGrant(assistantToken, cookieToken, exp)
	return expected != "" && subtle.ConstantTimeCompare([]byte(grant), []byte(expected)) == 1
}

func (s *Server) isTrustedLoopbackBrowser(r *http.Request, requireOrigin bool) bool {
	if src := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Mynet-Client-Source"))); src == "mcp" || src == "model" || src == "llm" {
		return false
	}
	remoteHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remoteHost = r.RemoteAddr
	}
	ip := net.ParseIP(strings.Trim(remoteHost, "[]"))
	if ip == nil || !ip.IsLoopback() {
		return false
	}
	u := url.URL{Host: r.Host}
	reqHost := strings.ToLower(u.Hostname())
	if reqHost != "localhost" && (net.ParseIP(reqHost) == nil || !net.ParseIP(reqHost).IsLoopback()) {
		return false
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if requireOrigin {
		if origin == "" || origin != "http://"+r.Host {
			return false
		}
	} else if origin != "" && origin != "http://"+r.Host {
		return false
	}
	tok := s.Token()
	if len(tok) < minStrongTokenLen {
		return false
	}
	cookie, err := r.Cookie(AuthCookieName)
	if err != nil || cookie.Value == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(tok)) == 1
}

// handleAssistantSessionGrant issues a short-lived HMAC browser grant for same-origin
// loopback WebUI/Lite sessions holding the HttpOnly mynet_local cookie.
func (s *Server) handleAssistantSessionGrant(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "code": "method_not_allowed", "message": "GET only"})
		return
	}
	if !s.isTrustedLoopbackBrowser(r, false) {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"success": false,
			"code":    "untrusted_browser_session",
			"message": "仅本机回环同源页面可获取确认会话凭据",
		})
		return
	}
	s.mu.Lock()
	assistantTok := s.assistantToken
	revoked := s.localAuthRevoked
	s.mu.Unlock()
	if revoked || len(assistantTok) < minStrongTokenLen {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"success": false,
			"code":    "assistant_auth_unavailable",
			"message": "本机可信确认通道尚未初始化或已撤销",
		})
		return
	}
	exp := s.now().UTC().Add(assistantGrantTTL)
	grant := issueAssistantBrowserGrant(assistantTok, s.Token(), exp)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"success":    true,
		"channel":    "webui_loopback",
		"grant":      grant,
		"expires_at": exp.Format(time.RFC3339),
	})
}

// normalizeAndValidateDomain cleans a domain entry and checks standard DNS hostname syntax.
func normalizeAndValidateDomain(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 || strings.ContainsAny(s, " \t\r\n/\\:@*?[]") {
		return s, false
	}
	if net.ParseIP(s) != nil {
		return s, false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return s, false
	}
	for _, lbl := range labels {
		if !domainLabelRe.MatchString(lbl) {
			return s, false
		}
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 {
		return s, false
	}
	return s, true
}

type domainBatchResult struct {
	Valid   []string
	Invalid []string
	Dupes   []string
}

func extractDomainBatch(args map[string]any) domainBatchResult {
	var rawList []string
	if list := toStringSlice(args["domains"]); len(list) > 0 {
		rawList = append(rawList, list...)
	}
	if single := strings.TrimSpace(anyToString(args["domain"])); single != "" {
		rawList = append(rawList, single)
	}
	res := domainBatchResult{}
	seen := map[string]bool{}
	for _, item := range rawList {
		norm, ok := normalizeAndValidateDomain(item)
		if !ok {
			if trimmed := strings.TrimSpace(item); trimmed != "" {
				res.Invalid = append(res.Invalid, trimmed)
			}
			continue
		}
		if seen[norm] {
			res.Dupes = append(res.Dupes, norm)
			continue
		}
		seen[norm] = true
		res.Valid = append(res.Valid, norm)
	}
	return res
}

type domainDiffPreview struct {
	Added     []string
	Removed   []string
	Ignored   []string
	Invalid   []string
	Resulting []string
}

func computeDomainDiff(action string, existing []string, batch domainBatchResult) domainDiffPreview {
	normExisting := make([]string, 0, len(existing))
	existingSet := map[string]bool{}
	for _, d := range existing {
		n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if n != "" && !existingSet[n] {
			existingSet[n] = true
			normExisting = append(normExisting, n)
		}
	}

	diff := domainDiffPreview{
		Invalid: append([]string{}, batch.Invalid...),
		Ignored: append([]string{}, batch.Dupes...),
	}

	switch action {
	case "add":
		next := append([]string{}, normExisting...)
		for _, d := range batch.Valid {
			if existingSet[d] {
				diff.Ignored = append(diff.Ignored, d)
				continue
			}
			existingSet[d] = true
			next = append(next, d)
			diff.Added = append(diff.Added, d)
		}
		diff.Resulting = next
	case "remove":
		toRemove := map[string]bool{}
		for _, d := range batch.Valid {
			if existingSet[d] {
				toRemove[d] = true
				diff.Removed = append(diff.Removed, d)
			} else {
				diff.Ignored = append(diff.Ignored, d)
			}
		}
		next := make([]string, 0, len(normExisting))
		for _, d := range normExisting {
			if !toRemove[d] {
				next = append(next, d)
			}
		}
		diff.Resulting = next
	default:
		diff.Resulting = normExisting
	}
	return diff
}

// OperationHistoryEntry stores a redacted, compact record of completed assistant actions (AS16).
type OperationHistoryEntry struct {
	OperationID       string         `json:"operation_id"`
	ActionID          string         `json:"action_id"`
	TargetIdentity    string         `json:"target_identity"`
	State             OperationState `json:"state"`
	Verified          bool           `json:"verified"`
	Summary           string         `json:"summary"`
	Recoverable       bool           `json:"recoverable"`
	RollbackActionID  string         `json:"rollback_action_id,omitempty"`
	RollbackArgs      map[string]any `json:"rollback_args,omitempty"`
	ParentOperationID string         `json:"parent_operation_id,omitempty"`
	CreatedAt         time.Time      `json:"created_at"`
	UpdatedAt         time.Time      `json:"updated_at"`
}

func assistantHistoryPath() string {
	varDir := shared.VarDir()
	if strings.TrimSpace(varDir) == "" {
		return ""
	}
	return filepath.Join(varDir, "assistant-history.json")
}

func (m *assistantOperationManager) loadHistoryLocked() {
	if m.historyLoaded {
		return
	}
	m.historyLoaded = true
	p := assistantHistoryPath()
	if p == "" {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var entries []OperationHistoryEntry
	if err := json.Unmarshal(raw, &entries); err == nil {
		m.history = entries
	}
}

func (m *assistantOperationManager) saveHistoryLocked() {
	p := assistantHistoryPath()
	if p == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	raw, err := json.MarshalIndent(m.history, "", "  ")
	if err != nil {
		return
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err == nil {
		_ = os.Rename(tmp, p)
	}
}

func buildRollbackSpecForHistory(op *AssistantOperation) (bool, string, map[string]any) {
	if op.State != OpStateSucceeded && op.State != OpStatePartial {
		return false, "", nil
	}
	preflight, _ := op.RedactedEvidence["preflight"].(map[string]any)
	switch op.ActionID {
	case "local.accel.toggle":
		if cur, ok := preflight["current"].(map[string]any); ok {
			if prevEnabled, ok := cur["enabled"].(bool); ok {
				args := map[string]any{"enabled": prevEnabled}
				if prevDNS, ok := cur["dns_enabled"].(bool); ok {
					args["dns_enabled"] = prevDNS
				}
				return true, "local.accel.toggle", args
			}
		}
	case "local.accel.domains.manage":
		action := strings.ToLower(strings.TrimSpace(anyToString(op.storedArgs["action"])))
		if action == "add" {
			added := toStringSlice(preflight["added_domains"])
			if len(added) == 0 {
				if single := strings.TrimSpace(anyToString(op.storedArgs["domain"])); single != "" {
					added = []string{single}
				}
			}
			if len(added) > 0 {
				return true, "local.accel.domains.manage", map[string]any{"action": "remove", "domains": added}
			}
		} else if action == "remove" {
			removed := toStringSlice(preflight["removed_domains"])
			if len(removed) == 0 {
				if single := strings.TrimSpace(anyToString(op.storedArgs["domain"])); single != "" {
					removed = []string{single}
				}
			}
			if len(removed) > 0 {
				return true, "local.accel.domains.manage", map[string]any{"action": "add", "domains": removed}
			}
		}
	case "local.utc_relay.toggle":
		if cur, ok := preflight["current"].(map[string]any); ok {
			if prevEnabled, ok := cur["enabled"].(bool); ok {
				return true, "local.utc_relay.toggle", map[string]any{"enabled": prevEnabled}
			}
		}
	case "remote.upgrade.run":
		if op.TaskRef != "" {
			return true, "network.operation.rollback", map[string]any{"operation_id": op.TaskRef}
		}
	}
	if op.RecoverySpec != nil {
		if rec, _ := op.RecoverySpec["recoverable"].(bool); rec {
			if rbID := strings.TrimSpace(anyToString(op.RecoverySpec["rollback_action_id"])); rbID != "" {
				return true, rbID, nil
			}
		}
	}
	return false, "", nil
}

func summarizeOperationHistory(op *AssistantOperation) string {
	switch op.ActionID {
	case "local.accel.toggle":
		if enabled, _ := op.storedArgs["enabled"].(bool); enabled {
			return "开启本机域名加速"
		}
		return "关闭本机域名加速"
	case "local.accel.domains.manage":
		act := strings.ToLower(strings.TrimSpace(anyToString(op.storedArgs["action"])))
		batch := extractDomainBatch(op.storedArgs)
		verb := "更新"
		if act == "add" {
			verb = "添加"
		} else if act == "remove" {
			verb = "移除"
		}
		if len(batch.Valid) == 1 {
			return fmt.Sprintf("%s加速域名 %s", verb, batch.Valid[0])
		}
		if len(batch.Valid) > 1 {
			return fmt.Sprintf("批量%s %d 个加速域名", verb, len(batch.Valid))
		}
		return "管理自定义加速域名"
	case "local.utc_relay.toggle":
		if enabled, _ := op.storedArgs["enabled"].(bool); enabled {
			return "启动本机加密中转"
		}
		return "暂停本机加密中转"
	case "local.upgrade.run":
		comp := strings.TrimSpace(anyToString(op.storedArgs["component"]))
		if comp == "" {
			comp = "all"
		}
		return fmt.Sprintf("升级本机组件（%s）", comp)
	case "remote.upgrade.run":
		return fmt.Sprintf("远端升级 %s", strings.TrimSpace(anyToString(op.storedArgs["target"])))
	default:
		return op.ActionID
	}
}

func (m *assistantOperationManager) recordHistoryLocked(op *AssistantOperation) {
	m.loadHistoryLocked()
	recoverable, rbAction, rbArgs := buildRollbackSpecForHistory(op)
	entry := OperationHistoryEntry{
		OperationID:       op.OperationID,
		ActionID:          op.ActionID,
		TargetIdentity:    op.TargetIdentity,
		State:             op.State,
		Verified:          op.Verified,
		Summary:           summarizeOperationHistory(op),
		Recoverable:       recoverable,
		RollbackActionID:  rbAction,
		RollbackArgs:      rbArgs,
		ParentOperationID: op.ParentOperationID,
		CreatedAt:         op.CreatedAt,
		UpdatedAt:         op.UpdatedAt,
	}
	// Replace existing entry if same operation_id updated
	replaced := false
	for i := range m.history {
		if m.history[i].OperationID == entry.OperationID {
			m.history[i] = entry
			replaced = true
			break
		}
	}
	if !replaced {
		m.history = append([]OperationHistoryEntry{entry}, m.history...)
	}
	sort.Slice(m.history, func(i, j int) bool {
		return m.history[i].UpdatedAt.After(m.history[j].UpdatedAt)
	})
	if len(m.history) > maxOperationHistoryRows {
		m.history = m.history[:maxOperationHistoryRows]
	}
	m.saveHistoryLocked()
}

func (s *Server) handleAssistantOperationHistory(w http.ResponseWriter, r *http.Request) {
	if _, authErr := s.verifyLocalAuth(r); authErr != "" && !s.isTrustedLoopbackBrowser(r, false) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"success": false,
			"code":    "unauthenticated",
			"message": "查询操作历史需要本机可信会话",
		})
		return
	}
	targetFilter := strings.TrimSpace(r.URL.Query().Get("target_identity"))
	limit := 30
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		if n, err := strconv.Atoi(rawLimit); err == nil && n > 0 && n <= 100 {
			limit = n
		}
	}
	mgr := s.opManager()
	mgr.mu.Lock()
	mgr.loadHistoryLocked()
	items := make([]OperationHistoryEntry, 0, limit)
	for _, entry := range mgr.history {
		if targetFilter != "" && entry.TargetIdentity != targetFilter {
			continue
		}
		items = append(items, entry)
		if len(items) >= limit {
			break
		}
	}
	mgr.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"items":   items,
		"total":   len(items),
	})
}
