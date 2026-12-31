package localapi

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mynet-club/mynet_agent/shared/utils"
)

// OperationState 对齐 as03-action-contracts.md 与 assistant-v2.md §4 的 13 态状态机。
type OperationState string

const (
	OpStateDraft                OperationState = "draft"
	OpStateNeedsInput           OperationState = "needs_input"
	OpStatePreflight            OperationState = "preflight_ok"
	OpStateAwaitingConfirmation OperationState = "awaiting_confirm"
	OpStateRunning              OperationState = "running"
	OpStateVerifying            OperationState = "verifying"
	OpStateSucceeded            OperationState = "succeeded"
	OpStatePartial              OperationState = "partial"
	OpStateFailed               OperationState = "failed"
	OpStateUnknown              OperationState = "unknown"
	OpStateCancelled            OperationState = "cancelled"
	OpStateExpired              OperationState = "expired"
	OpStateRolledBack           OperationState = "rolled_back"
)

const (
	assistantOperationSchemaVersion = "1.0.0"
	defaultPreviewTTL               = 10 * time.Minute
	defaultConfirmTTL               = 5 * time.Minute
	maxConfirmTTL                   = 5 * time.Minute
	minStrongTokenLen               = 16
	maxAssistantOps                 = 500
)

var (
	errAuthRevoked         = errors.New("authorization revoked")
	errAuthUnauthenticated = errors.New("local authentication required")
	errAuthWeakToken       = errors.New("local token strength insufficient")
)

// ActionAuthContext 携带执行前重新鉴权所需的主体、会话、目标与动作元数据。
type ActionAuthContext struct {
	ActorID       string
	SessionID     string
	TargetDevice  string
	ActionID      string
	Permission    string
	Capability    string
	RiskLevel     ActionRiskLevel
	Scope         ActionScope
	AuthTokenHash string
}

// AssistantOperation 保存单个进程内的操作，重启后必须重新预览和确认。
type AssistantOperation struct {
	confirmedBy            string
	SchemaVersion          string `json:"schema_version"`
	OperationID            string `json:"operation_id"`
	Revision               int64  `json:"revision"`
	ActorID                string `json:"actor_id"`
	SessionID              string `json:"session_id"`
	TargetIdentity         string `json:"target_identity"`
	ActionID               string `json:"action_id"`
	ActionVersion          string `json:"action_version"`
	NormalizedParamsDigest string `json:"normalized_params_digest"`
	PreStateVersion        string `json:"pre_state_version"`
	PlanID                 string `json:"plan_id,omitempty"`

	ExpiresAt         time.Time      `json:"expires_at"`
	IdempotencyKey    string         `json:"idempotency_key,omitempty"`
	State             OperationState `json:"state"`
	TaskRef           string         `json:"task_ref,omitempty"`
	ParentOperationID string         `json:"parent_operation_id,omitempty"`
	RedactedEvidence  map[string]any `json:"redacted_evidence,omitempty"`
	RecoverySpec      map[string]any `json:"recovery_spec,omitempty"`
	Verified          bool           `json:"verified"`
	FailureCode       string         `json:"failure_code,omitempty"`
	CreatedAt         time.Time      `json:"created_at"`
	UpdatedAt         time.Time      `json:"updated_at"`

	// 内部敏感字段：绝不序列化到 JSON 响应或日志中。
	confirmationNonceHash [32]byte
	confirmationExpiresAt time.Time
	confirmedAt           time.Time
	consumedAt            time.Time
	nonceConsumed         bool
	userEventID           string
	userEventType         string
	owner                 string
	installerDigest       string
	storedArgs            map[string]any
	result                any
	resultIsError         bool
	resultRecorded        bool

	desktopPending, desktopClaimed bool
}

type assistantOperationManager struct {
	desktopWake     chan struct{}
	desktopSeen     time.Time
	mu              sync.Mutex
	ops             map[string]*AssistantOperation
	idempotency     map[string]string // actorID|idempotencyKey -> operationID
	usedUserEvents  map[string]string // userEventID -> operationID
	revokedActors   map[string]bool
	revokedSessions map[string]bool
	revokedPerms    map[string]bool // actorID|permission -> true
	historyLoaded   bool
	history         []OperationHistoryEntry
}

func newAssistantOperationManager() *assistantOperationManager {
	return &assistantOperationManager{
		desktopWake:     make(chan struct{}, 1),
		ops:             make(map[string]*AssistantOperation),
		idempotency:     make(map[string]string),
		usedUserEvents:  make(map[string]string),
		revokedActors:   make(map[string]bool),
		revokedSessions: make(map[string]bool),
		revokedPerms:    make(map[string]bool),
	}
}

func (m *assistantOperationManager) prune(now time.Time) {
	for id, op := range m.ops {
		if op.State == OpStateAwaitingConfirmation && now.After(op.ExpiresAt) {
			op.State = OpStateExpired
			op.Revision++
			op.UpdatedAt = now
			op.confirmationNonceHash = [32]byte{}
		}
		if (op.resultRecorded || op.State == OpStateExpired || op.State == OpStateCancelled) && now.Sub(op.UpdatedAt) > 2*time.Hour {
			delete(m.ops, id)
		}
	}
	if len(m.ops) > maxAssistantOps {
		type entry struct {
			id string
			at time.Time
		}
		list := make([]entry, 0, len(m.ops))
		for id, op := range m.ops {
			if op.State != OpStateRunning && op.State != OpStateVerifying {
				list = append(list, entry{id: id, at: op.UpdatedAt})
			}
		}
		sort.Slice(list, func(i, j int) bool { return list[i].at.Before(list[j].at) })
		for i := 0; i < len(list) && len(m.ops) > maxAssistantOps; i++ {
			delete(m.ops, list[i].id)
		}
	}
	for k, id := range m.idempotency {
		if m.ops[id] == nil {
			delete(m.idempotency, k)
		}
	}
	for k, id := range m.usedUserEvents {
		if m.ops[id] == nil {
			delete(m.usedUserEvents, k)
		}
	}
}

type mcpPreviewContext struct {
	externalLocal bool
	owner         string
	actorID       string
	sessionID     string
	source        string
}

type trustedPreviewRequest struct {
	Name           string         `json:"name"`
	Arguments      map[string]any `json:"arguments"`
	ActorID        string         `json:"actor_id,omitempty"`
	SessionID      string         `json:"session_id,omitempty"`
	TargetDeviceID string         `json:"target_device_id,omitempty"`
	IdempotencyKey string         `json:"idempotency_key,omitempty"`
}

type trustedConfirmRequest struct {
	OperationID            string `json:"operation_id"`
	ActorID                string `json:"actor_id"`
	SessionID              string `json:"session_id"`
	TargetDeviceID         string `json:"target_device_id"`
	NormalizedParamsDigest string `json:"normalized_params_digest"`
	PreStateVersion        string `json:"pre_state_version"`
	UserEventID            string `json:"user_event_id"`
	UserEventType          string `json:"user_event_type"`
	UserConfirmed          bool   `json:"user_confirmed"`
	TTLSeconds             int    `json:"ttl_seconds,omitempty"`
}

type trustedExecuteRequest struct {
	OperationID            string         `json:"operation_id"`
	ConfirmationNonce      string         `json:"confirmation_nonce"`
	ActorID                string         `json:"actor_id"`
	SessionID              string         `json:"session_id"`
	TargetDeviceID         string         `json:"target_device_id"`
	NormalizedParamsDigest string         `json:"normalized_params_digest,omitempty"`
	IdempotencyKey         string         `json:"idempotency_key,omitempty"`
	Arguments              map[string]any `json:"arguments,omitempty"`
}

type trustedCancelRequest struct {
	OperationID string `json:"operation_id"`
	ActorID     string `json:"actor_id"`
	SessionID   string `json:"session_id"`
}

func (s *Server) now() time.Time {
	if s.nowFunc != nil {
		return s.nowFunc()
	}
	return time.Now()
}

func (s *Server) opManager() *assistantOperationManager {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.assistantOps == nil {
		s.assistantOps = newAssistantOperationManager()
	}
	return s.assistantOps
}

// RotateAssistantToken 轮换本机强鉴权 token，旧 token 立即失效。
func (s *Server) RotateAssistantToken() string {
	tok := newToken()
	s.mu.Lock()
	s.assistantToken = tok
	s.localAuthRevoked = false
	s.mu.Unlock()
	return tok
}

// SetAssistantToken 显式设置本机强鉴权 token（供测试或组合根注入）。
func (s *Server) SetAssistantToken(tok string) {
	s.mu.Lock()
	s.assistantToken = strings.TrimSpace(tok)
	s.localAuthRevoked = false
	s.mu.Unlock()
}

// RevokeAssistantAuth 撤销本机强鉴权，使所有待执行确认与后续确认立即失效。
func (s *Server) RevokeAssistantAuth() {
	s.mu.Lock()
	s.assistantToken = ""
	s.localAuthRevoked = true
	s.mu.Unlock()
}

// RevokeActor 撤销指定主体的执行授权。
func (s *Server) RevokeActor(actorID string) {
	actorID = strings.TrimSpace(actorID)
	if actorID == "" {
		return
	}
	m := s.opManager()
	m.mu.Lock()
	m.revokedActors[actorID] = true
	m.mu.Unlock()
}

// RevokeSession 撤销指定会话的执行授权。
func (s *Server) RevokeSession(sessionID string) {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return
	}
	m := s.opManager()
	m.mu.Lock()
	m.revokedSessions[sessionID] = true
	m.mu.Unlock()
}

// RevokePermission 撤销指定主体的特定权限。
func (s *Server) RevokePermission(actorID, permission string) {
	actorID = strings.TrimSpace(actorID)
	permission = strings.TrimSpace(permission)
	if actorID == "" || permission == "" {
		return
	}
	m := s.opManager()
	m.mu.Lock()
	m.revokedPerms[actorID+"|"+permission] = true
	m.mu.Unlock()
}

func (s *Server) verifyLocalAuth(r *http.Request) (string, string) {
	if !s.checkHost(r) || !s.checkOrigin(r) {
		return "", "invalid_host_or_origin"
	}
	s.mu.Lock()
	expected := s.assistantToken
	revoked := s.localAuthRevoked
	s.mu.Unlock()

	if revoked {
		return "", "auth_revoked"
	}
	if len(expected) < minStrongTokenLen {
		return "", "unauthenticated"
	}

	candidate := ""
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authHeader) > 7 && strings.EqualFold(authHeader[:7], "Bearer ") {
		candidate = strings.TrimSpace(authHeader[7:])
	}
	if candidate != "" {
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(expected)) != 1 {
			return "", "invalid_local_token"
		}
		sum := sha256.Sum256([]byte(candidate))
		return hex.EncodeToString(sum[:]), ""
	}
	return "", "unauthenticated"
}

func (s *Server) checkActionAuthorizationLocked(ctx ActionAuthContext, m *assistantOperationManager) error {
	s.mu.Lock()
	revoked := s.localAuthRevoked
	curTok := s.assistantToken
	s.mu.Unlock()
	if revoked {
		return errAuthRevoked
	}
	if len(curTok) < minStrongTokenLen {
		return errAuthUnauthenticated
	}
	curHash := sha256.Sum256([]byte(curTok))
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(curHash[:])), []byte(ctx.AuthTokenHash)) != 1 {
		return errAuthRevoked
	}
	if strings.TrimSpace(ctx.ActorID) == "" || strings.TrimSpace(ctx.SessionID) == "" || strings.TrimSpace(ctx.ActionID) == "" {
		return errAuthUnauthenticated
	}
	if m.revokedActors[ctx.ActorID] || m.revokedSessions[ctx.SessionID] || (ctx.Permission != "" && m.revokedPerms[ctx.ActorID+"|"+ctx.Permission]) {
		return errAuthRevoked
	}
	if s.AuthorizeAction != nil {
		if err := s.AuthorizeAction(ctx); err != nil {
			return err
		}
	}
	return nil
}

func hashCanonicalJSON(v any) string {
	raw, _ := json.Marshal(v)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func cloneAnyMap(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		out := make(map[string]any, len(m))
		for k, v := range m {
			out[k] = v
		}
		return out
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil || out == nil {
		return map[string]any{}
	}
	return out
}

func normalizeActionParams(resolved ActionResolution, args map[string]any) map[string]any {
	out := cloneAnyMap(resolved.Args)
	if out == nil {
		out = map[string]any{}
	}
	for _, drop := range []string{
		"confirm", "confirmed", "approved",
		"confirmation_nonce", "idempotency_key",
		"user_event_id", "user_event_type", "user_confirmed",
		"actor_id", "session_id", "target_device_id", "device_id",
	} {
		delete(out, drop)
	}
	switch resolved.ActionID {
	case "local.accel.domains.manage":
		if act := strings.ToLower(strings.TrimSpace(anyToString(out["action"]))); act != "" {
			out["action"] = act
		}
		if dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(anyToString(out["domain"])), ".")); dom != "" {
			out["domain"] = dom
		}
		if list := toStringSlice(out["domains"]); len(list) > 0 {
			batch := extractDomainBatch(out)
			out["domains"] = batch.Valid
			if len(batch.Valid) == 1 && anyToString(out["domain"]) == "" {
				out["domain"] = batch.Valid[0]
			}
		}
	case "local.upgrade.run":
		comp := strings.ToLower(strings.TrimSpace(anyToString(out["component"])))
		if comp == "" {
			comp = "all"
		}
		out["component"] = comp
		if ch := strings.ToLower(strings.TrimSpace(anyToString(out["channel"]))); ch != "" {
			out["channel"] = ch
		}
	case "local.node.claim":
		if nid := strings.TrimSpace(anyToString(out["node_id"])); nid != "" {
			out["node_id"] = nid
		}
		if tok := strings.TrimSpace(anyToString(out["token"])); tok != "" {
			out["token_sha256"] = hashCanonicalJSON(tok)
			delete(out, "token")
		}
		if vt := strings.ToLower(strings.TrimSpace(anyToString(out["vpn_type"]))); vt != "" {
			out["vpn_type"] = vt
		}
		if ep := strings.TrimSpace(anyToString(out["endpoint"])); ep != "" {
			out["endpoint"] = ep
		}
	case "local.config.use":
		mode := strings.ToLower(strings.TrimSpace(anyToString(out["mode"])))
		if mode == "" {
			mode = "online"
		}
		out["mode"] = mode
		if tid := strings.TrimSpace(anyToString(out["tenant_id"])); tid != "" {
			out["tenant_id"] = tid
		}
		if nid := strings.TrimSpace(anyToString(out["node_id"])); nid != "" {
			out["node_id"] = nid
		}
	case "local.gateway_proxy.set":
		role := strings.ToLower(strings.TrimSpace(anyToString(out["role"])))
		if role == "" {
			role = "client"
		}
		region := strings.ToLower(strings.TrimSpace(anyToString(out["region"])))
		if region == "" {
			region = "domestic"
		}
		policy := strings.ToLower(strings.TrimSpace(anyToString(out["policy"])))
		if policy == "" {
			policy = "blacklist"
		}
		out["role"] = role
		out["region"] = region
		out["policy"] = policy
	case "cloud.node.create":
		if name := strings.TrimSpace(anyToString(out["node_name"])); name != "" {
			out["node_name"] = name
		}
		vt := strings.ToLower(strings.TrimSpace(anyToString(out["vpn_type"])))
		if vt == "" {
			vt = "gnb"
		}
		out["vpn_type"] = vt
	case "cloud.node.issue_claim_token":
		if nid := strings.TrimSpace(anyToString(out["node_id"])); nid != "" {
			out["node_id"] = nid
		}
	case "remote.deploy.node", "remote.gateway.set_dns", "remote.deploy.openwrt", "remote.upgrade.run":
		tr := strings.ToLower(strings.TrimSpace(anyToString(out["transport"])))
		if tr == "" {
			tr = "ssh"
		}
		out["transport"] = tr
		out["port"] = intArg(out, "port", 22)
		if tgt := strings.TrimSpace(anyToString(out["target"])); tgt != "" {
			out["target"] = tgt
		}
		if ch := strings.ToLower(strings.TrimSpace(anyToString(out["channel"]))); ch != "" {
			out["channel"] = ch
		}
	case "network.tuning.apply":
		act := strings.ToLower(strings.TrimSpace(anyToString(out["action"])))
		out["action"] = act
		scope := strings.ToLower(strings.TrimSpace(anyToString(out["scope"])))
		if scope == "" {
			if strings.TrimSpace(anyToString(out["target"])) != "" {
				scope = "remote"
			} else {
				scope = "local"
			}
		}
		out["scope"] = scope
		tr := strings.ToLower(strings.TrimSpace(anyToString(out["transport"])))
		if tr == "" {
			tr = "ssh"
		}
		out["transport"] = tr
		out["port"] = intArg(out, "port", 22)
		if act == "enable_mss_clamp" && strings.TrimSpace(anyToString(out["iface"])) == "" {
			out["iface"] = "gnb_tun"
		}
	case "help.kb.contribute":
		if _, ok := out["anonymize_network"].(bool); !ok {
			out["anonymize_network"] = true
		}
	}
	return out
}

func computeNormalizedParamsDigest(resolved ActionResolution, args map[string]any) (string, map[string]any) {
	norm := normalizeActionParams(resolved, args)
	return hashCanonicalJSON(norm), norm
}

func (s *Server) localDeviceIdentity() string {
	if fp := strings.TrimSpace(s.fingerprint()); fp != "" {
		return "local:" + fp
	}
	if mid := strings.TrimSpace(s.machineID()); mid != "" {
		return "local:" + mid
	}
	if _, nodeID := utils.ActiveNodeInfo(); nodeID != "" {
		return "local:node:" + nodeID
	}
	return "local:default"
}

func (s *Server) resolveTargetIdentity(resolved ActionResolution, args map[string]any) string {
	if resolved.ActionID == "network.tuning.apply" && strArg(args, "target") == "" {
		return s.localDeviceIdentity()
	}
	switch {
	case resolved.Definition.Scope == ActionScopeRemote || ((resolved.ActionID == "network.tuning.apply" || resolved.ActionID == "network.operation.rollback") && strArg(args, "target") != ""):
		tr := strings.ToLower(strings.TrimSpace(anyToString(args["transport"])))
		if tr == "" {
			tr = "ssh"
		}
		tgt := strings.ToLower(strings.TrimSpace(anyToString(args["target"])))
		port := intArg(args, "port", 22)
		base := fmt.Sprintf("remote:%s:%s:%d", tr, tgt, port)
		if nid := strings.TrimSpace(anyToString(args["node_id"])); nid != "" {
			base += "#node=" + nid
		}
		return base
	case resolved.Definition.Scope == ActionScopeCloud:
		tenant := "local"
		if st := readMCPCredential(); st.Cred != nil && strings.TrimSpace(st.Cred.TenantID) != "" {
			tenant = strings.TrimSpace(st.Cred.TenantID)
		}
		if nid := strings.TrimSpace(anyToString(args["node_id"])); nid != "" {
			return fmt.Sprintf("cloud:tenant=%s:node=%s", tenant, nid)
		}
		return fmt.Sprintf("cloud:tenant=%s", tenant)
	case resolved.ActionID == "network.task.cancel":
		return fmt.Sprintf("network:task=%s", strings.TrimSpace(anyToString(args["task_id"])))
	case resolved.ActionID == "network.operation.rollback":
		return fmt.Sprintf("network:rollback=%s", strings.TrimSpace(anyToString(args["operation_id"])))
	default:
		return s.localDeviceIdentity()
	}
}

func (s *Server) computePreStateVersion(resolved ActionResolution, args map[string]any, targetIdentity, owner string) (string, error) {
	switch resolved.ActionID {
	case "local.accel.toggle", "local.accel.domains.manage":
		cur, err := s.callLocalJSON(http.MethodGet, "/api/v1/acceleration", nil)
		if err != nil {
			return "", fmt.Errorf("读取本机加速状态失败: %w", err)
		}
		cfg, _ := cur.(map[string]any)
		if cfg == nil {
			cfg = map[string]any{}
		}
		return hashCanonicalJSON(map[string]any{
			"target":         targetIdentity,
			"enabled":        cfg["enabled"],
			"dns_enabled":    cfg["dns_enabled"],
			"custom_domains": cfg["custom_domains"],
			"dns_sources":    cfg["dns_sources"],
			"custom_dns":     cfg["custom_dns"],
		}), nil

	case "local.utc_relay.toggle":
		cur, err := s.callLocalJSON(http.MethodGet, "/api/v1/utc/relay/status", nil)
		if err != nil {
			return "", fmt.Errorf("读取本机中转状态失败: %w", err)
		}
		m, _ := cur.(map[string]any)
		if m == nil {
			m = map[string]any{}
		}
		return hashCanonicalJSON(map[string]any{
			"target":         targetIdentity,
			"enabled":        m["enabled"],
			"configured":     m["configured"],
			"running":        m["running"],
			"listen_port":    m["listen_port"],
			"bandwidth_mbps": m["bandwidth_mbps"],
			"max_pairs":      m["max_pairs"],
		}), nil

	case "local.repair.run", "local.repair.apply_config", "local.repair.refresh_routes", "local.repair.restart_gnb", "local.repair.restart_wireguard":
		statusData, _ := s.callLocalJSON(http.MethodGet, "/api/v1/status", nil)
		identity := s.readCurrentIdentitySummary()
		return hashCanonicalJSON(map[string]any{
			"target":   targetIdentity,
			"status":   statusData,
			"identity": identity,
		}), nil

	case "local.share.write":
		cfg := s.readLocalShareConfig()
		rel := strings.TrimSpace(anyToString(args["path"]))
		target, err := safeSharePath(cfg.Path, rel)
		if err != nil {
			return "", err
		}
		fileState := map[string]any{"exists": false}
		if info, serr := os.Lstat(target); serr == nil {
			fileState["exists"] = true
			fileState["size"] = info.Size()
			fileState["mod_unix_nano"] = info.ModTime().UnixNano()
			if info.Mode().IsRegular() && info.Size() <= 64*1024 {
				if raw, rerr := os.ReadFile(target); rerr == nil {
					fileState["sha256"] = hashCanonicalJSON(string(raw))
				}
			}
		}
		return hashCanonicalJSON(map[string]any{
			"target":  targetIdentity,
			"enabled": cfg.Enabled,
			"root":    cfg.Path,
			"path":    rel,
			"file":    fileState,
		}), nil

	case "local.upgrade.set_config", "local.upgrade.run":
		if s.UpgradeStatus == nil {
			return hashCanonicalJSON(map[string]any{
				"target":            targetIdentity,
				"upgrade_status_ok": false,
			}), nil
		}
		cur, err := s.callLocalJSON(http.MethodGet, "/api/v1/upgrade/status", nil)
		if err != nil {
			return "", fmt.Errorf("读取本机升级状态失败: %w", err)
		}
		m, _ := cur.(map[string]any)
		if m == nil {
			m = map[string]any{}
		}
		return hashCanonicalJSON(map[string]any{
			"target":                    targetIdentity,
			"enabled":                   m["enabled"],
			"channel":                   m["channel"],
			"mode":                      m["mode"],
			"check_interval_hours":      m["check_interval_hours"],
			"maintenance_window":        m["maintenance_window"],
			"pinned_version":            m["pinned_version"],
			"current_version":           m["current_version"],
			"available_version":         m["available_version"],
			"last_result":               m["last_result"],
			"pending_rollback":          m["pending_rollback"],
			"components":                m["components"],
			"component_states":          m["component_states"],
			"manifest_aligned":          m["manifest_aligned"],
			"installed_product_version": m["installed_product_version"],
			"target_product_version":    m["target_product_version"],
		}), nil

	case "local.node.claim", "local.config.use":
		identity := s.readCurrentIdentitySummary()
		return hashCanonicalJSON(map[string]any{
			"target":      targetIdentity,
			"identity":    identity,
			"fingerprint": s.fingerprint(),
			"machine_id":  s.machineID(),
		}), nil

	case "local.gateway_proxy.set":
		if s.ProxyLoad == nil {
			return hashCanonicalJSON(map[string]any{
				"target":       targetIdentity,
				"proxy_loaded": false,
			}), nil
		}
		cur, err := s.callLocalJSON(http.MethodGet, "/api/v1/plugin/proxy", nil)
		if err != nil {
			return "", fmt.Errorf("读取旁路网关策略失败: %w", err)
		}
		return hashCanonicalJSON(map[string]any{
			"target": targetIdentity,
			"proxy":  cur,
		}), nil

	case "network.monitor.configure":
		n := &s.network
		n.historyMu.Lock()
		n.load()
		p := n.history.Policy
		n.historyMu.Unlock()
		return hashCanonicalJSON(map[string]any{
			"target":           targetIdentity,
			"enabled":          p.Enabled,
			"interval_minutes": p.Minutes,
			"quiet_start":      p.Start,
			"quiet_end":        p.End,
		}), nil

	case "network.history.clear":
		n := &s.network
		n.historyMu.Lock()
		n.load()
		h := n.history
		var lastAt string
		if len(h.Records) > 0 {
			lastAt = h.Records[len(h.Records)-1].At.UTC().Format(time.RFC3339Nano)
		}
		n.historyMu.Unlock()
		return hashCanonicalJSON(map[string]any{
			"target":     targetIdentity,
			"count":      len(h.Records),
			"salt":       h.Salt,
			"last_alert": h.LastAlert,
			"last_at":    lastAt,
		}), nil

	case "network.task.cancel":
		ver, ok := s.network.taskStateVersion(strArg(args, "task_id"), owner)
		if !ok {
			return "", fmt.Errorf("任务已过期、服务已重启或调用方不匹配")
		}
		return ver, nil

	case "remote.upgrade.run", "network.operation.rollback":
		ver, ok := s.network.operationStateVersion(strArg(args, "operation_id"), owner)
		if !ok {
			return "", fmt.Errorf("操作已过期、正在执行或调用方不匹配")
		}
		return ver, nil

	case "network.tuning.apply":
		if opID := strings.TrimSpace(strArg(args, "operation_id")); opID != "" {
			ver, ok := s.network.operationStateVersion(opID, owner)
			if !ok {
				return "", fmt.Errorf("本机调优预览已过期或调用方不匹配")
			}
			return ver, nil
		}
		identity := s.readCurrentIdentitySummary()
		return hashCanonicalJSON(map[string]any{
			"target":   targetIdentity,
			"action":   strings.ToLower(strings.TrimSpace(strArg(args, "action"))),
			"iface":    strings.TrimSpace(strArg(args, "iface")),
			"identity": identity,
		}), nil

	case "remote.deploy.node", "remote.gateway.set_dns", "remote.deploy.openwrt":
		m, err := s.remoteAssistantProbe(resolved, args)
		if err != nil || m["preflight_ok"] != true {
			return "", errors.New("远端预检未通过")
		}
		return remoteAssistantVersion(targetIdentity, m), nil

	case "cloud.node.create", "cloud.node.issue_claim_token":
		st := readMCPCredential()
		tenant, userID := "", ""
		if st.Cred != nil {
			tenant = st.Cred.TenantID
			userID = st.Cred.UserID
		}
		return hashCanonicalJSON(map[string]any{
			"target":      targetIdentity,
			"tenant_id":   tenant,
			"user_id":     userID,
			"fingerprint": s.fingerprint(),
		}), nil

	case "help.kb.contribute":
		contribDir := filepath.Join(utils.LocalConfDir(), kbContribSubdir)
		slug := makeKBSlug(strings.TrimSpace(strArg(args, "title")))
		entries := map[string]any{}
		for _, ext := range []string{".md", ".json"} {
			matches, _ := filepath.Glob(filepath.Join(contribDir, "*-"+slug+ext))
			sort.Strings(matches)
			var files []map[string]any
			for _, p := range matches {
				if raw, err := os.ReadFile(p); err == nil {
					files = append(files, map[string]any{
						"name":   filepath.Base(p),
						"sha256": hashCanonicalJSON(string(raw)),
					})
				}
			}
			entries[ext] = files
		}
		return hashCanonicalJSON(map[string]any{
			"target":  targetIdentity,
			"slug":    slug,
			"entries": entries,
		}), nil

	default:
		return hashCanonicalJSON(map[string]any{
			"target": targetIdentity,
			"action": resolved.ActionID,
		}), nil
	}
}

func sanitizeOperationEvidence(v any) any {
	return sanitizeOperationMap(v, true)
}

func sanitizeOperationResult(v any) any {
	return sanitizeOperationMap(v, false)
}

func sanitizeOperationMap(v any, stripClaimToken bool) any {
	switch val := v.(type) {
	case string:
		return redactSecretsString(val)
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = sanitizeOperationMap(item, stripClaimToken)
		}
		return out
	case []string:
		out := make([]string, len(val))
		for i, item := range val {
			out[i] = redactSecretsString(item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			lk := strings.ToLower(k)
			switch lk {
			case "confirmation_nonce", "local_token", "auth_token", "refresh_token", "private_key", "api_token", "spki_sha256", "password", "secret":
				continue
			case "claim_token", "token", "qr_payload", "claim_url":
				if stripClaimToken {
					continue
				}
			}
			out[k] = sanitizeOperationMap(item, stripClaimToken)
		}
		return out
	default:
		return v
	}
}

func (s *Server) previewMCPOperation(resolved ActionResolution, pctx mcpPreviewContext) (any, bool) {
	now := s.now().UTC()
	owner := pctx.owner
	actorID := strings.TrimSpace(pctx.actorID)
	if actorID == "" {
		actorID = "local-user"
	}
	sessionID := strings.TrimSpace(pctx.sessionID)
	if sessionID == "" {
		sessionID = "local-session"
	}

	// 若调用方显式传入 target_device_id / device_id，必须与解析出的目标设备严格一致。
	explicitTarget := strings.TrimSpace(anyToString(resolved.Args["target_device_id"]))
	if explicitTarget == "" {
		explicitTarget = strings.TrimSpace(anyToString(resolved.Args["device_id"]))
	}
	targetIdentity := s.resolveTargetIdentity(resolved, resolved.Args)
	if explicitTarget != "" && explicitTarget != targetIdentity {
		return map[string]any{
			"error":           "目标设备不匹配，拒绝跨设备预览",
			"code":            "target_device_mismatch",
			"action_id":       resolved.ActionID,
			"target_identity": targetIdentity,
		}, true
	}

	paramsDigest, _ := computeNormalizedParamsDigest(resolved, resolved.Args)
	storedArgs := cloneAnyMap(resolved.Args)
	if networkTool(resolved.ToolName) || resolved.ToolName == "apply_network_tuning" {
		storedArgs["_owner"] = owner
	}

	var (
		preErr            error
		previewData       map[string]any
		previewIsError    bool
		opState           = OpStateAwaitingConfirmation
		preStateVersion   string
		planID            string
		taskRef           string
		parentOperationID string
		recoverySpec      map[string]any
		extraEvidence     map[string]any
	)

	switch resolved.ActionID {
	case "local.accel.toggle":
		enabled, ok := resolved.Args["enabled"].(bool)
		if !ok {
			return map[string]any{"error": "enabled (boolean) required", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		cur, err := s.callLocalJSON(http.MethodGet, "/api/v1/acceleration", nil)
		if err != nil {
			cur = map[string]any{}
		}
		preStateVersion, preErr = s.computePreStateVersion(resolved, resolved.Args, targetIdentity, owner)
		if preErr != nil {
			return map[string]any{"error": preErr.Error(), "code": "preflight_failed", "action_id": resolved.ActionID}, true
		}
		previewData = map[string]any{
			"dry_run":         true,
			"preflight_ok":    true,
			"current":         cur,
			"target_enabled":  enabled,
			"target_dns_only": resolved.Args["dns_enabled"],
		}
		recoverySpec = map[string]any{"recoverable": true, "rollback_action_id": "local.accel.toggle", "rollback_hint": "可再次预览并确认切回原加速开关状态"}

	case "local.accel.domains.manage":
		action := strings.ToLower(strings.TrimSpace(anyToString(resolved.Args["action"])))
		batch := extractDomainBatch(resolved.Args)
		if len(batch.Valid) == 0 {
			msg := "domain or domains is required for add/remove"
			if len(batch.Invalid) > 0 {
				msg = fmt.Sprintf("未检测到合法域名，非法输入：%s", strings.Join(batch.Invalid, ", "))
			}
			return map[string]any{"error": msg, "code": "invalid_arguments", "invalid_domains": batch.Invalid, "action_id": resolved.ActionID}, true
		}
		cur, err := s.callLocalJSON(http.MethodGet, "/api/v1/acceleration", nil)
		if err != nil {
			return map[string]any{"error": err.Error(), "code": "preflight_failed", "action_id": resolved.ActionID}, true
		}
		cfg, _ := cur.(map[string]any)
		if cfg == nil {
			cfg = map[string]any{}
		}
		existing := toStringSlice(cfg["custom_domains"])
		diff := computeDomainDiff(action, existing, batch)
		preStateVersion, preErr = s.computePreStateVersion(resolved, resolved.Args, targetIdentity, owner)
		if preErr != nil {
			return map[string]any{"error": preErr.Error(), "code": "preflight_failed", "action_id": resolved.ActionID}, true
		}
		previewData = map[string]any{
			"dry_run":                true,
			"preflight_ok":           true,
			"action":                 action,
			"domain":                 batch.Valid[0],
			"domains":                batch.Valid,
			"added_domains":          diff.Added,
			"removed_domains":        diff.Removed,
			"ignored_domains":        diff.Ignored,
			"invalid_domains":        diff.Invalid,
			"resulting_domains":      diff.Resulting,
			"current_custom_domains": existing,
		}
		recoverySpec = map[string]any{"recoverable": true, "rollback_action_id": "local.accel.domains.manage", "rollback_hint": "可反向预览并确认移除或恢复自定义域名"}

	case "local.utc_relay.toggle":
		enabled, ok := resolved.Args["enabled"].(bool)
		if !ok {
			return map[string]any{"error": "enabled (boolean) required", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		cur, err := s.callLocalJSON(http.MethodGet, "/api/v1/utc/relay/status", nil)
		if err != nil {
			cur = map[string]any{}
		}
		if m, ok := cur.(map[string]any); ok {
			delete(m, "spki_sha256")
		}
		preStateVersion, preErr = s.computePreStateVersion(resolved, resolved.Args, targetIdentity, owner)
		if preErr != nil {
			return map[string]any{"error": preErr.Error(), "code": "preflight_failed", "action_id": resolved.ActionID}, true
		}
		previewData = map[string]any{
			"dry_run":        true,
			"preflight_ok":   true,
			"current":        cur,
			"target_enabled": enabled,
		}
		recoverySpec = map[string]any{"recoverable": true, "rollback_action_id": "local.utc_relay.toggle", "rollback_hint": "可再次预览并确认切回原中转开关状态"}

	case "local.repair.run", "local.repair.apply_config", "local.repair.refresh_routes", "local.repair.restart_gnb", "local.repair.restart_wireguard":
		actionID := strings.TrimSpace(anyToString(resolved.Args["action_id"]))
		argv, ok := mcpRepairActionArgv[actionID]
		if !ok {
			return map[string]any{"error": "unsupported repair action_id: " + actionID, "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		preStateVersion, preErr = s.computePreStateVersion(resolved, resolved.Args, targetIdentity, owner)
		if preErr != nil {
			return map[string]any{"error": preErr.Error(), "code": "preflight_failed", "action_id": resolved.ActionID}, true
		}
		previewData = map[string]any{
			"dry_run":      true,
			"preflight_ok": true,
			"action_id":    actionID,
			"argv_preview": argv,
		}
		recoverySpec = map[string]any{"recoverable": false, "rollback_hint": "修复动作会重新应用本机配置或重启隧道服务，请通过只读健康检查复核"}

	case "local.share.write":
		cfg := s.readLocalShareConfig()
		if !cfg.Enabled {
			return map[string]any{"error": "本机共享文件夹未开启，拒绝写入", "code": "share_disabled", "action_id": resolved.ActionID}, true
		}
		rel := strings.TrimSpace(anyToString(resolved.Args["path"]))
		content, _ := resolved.Args["content"].(string)
		if rel == "" {
			return map[string]any{"error": "path is required", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		if len(content) > 64*1024 {
			return map[string]any{"error": "content exceeds 64KB limit", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		targetPath, err := safeSharePath(cfg.Path, rel)
		if err != nil {
			return map[string]any{"error": err.Error(), "code": "path_rejected", "action_id": resolved.ActionID}, true
		}
		_, statErr := os.Lstat(targetPath)
		preStateVersion, preErr = s.computePreStateVersion(resolved, resolved.Args, targetIdentity, owner)
		if preErr != nil {
			return map[string]any{"error": preErr.Error(), "code": "preflight_failed", "action_id": resolved.ActionID}, true
		}
		previewData = map[string]any{
			"dry_run":             true,
			"preflight_ok":        true,
			"path":                rel,
			"bytes":               len(content),
			"overwrites_existing": statErr == nil,
			"share_root":          cfg.Path,
		}
		recoverySpec = map[string]any{"recoverable": statErr == nil, "rollback_hint": "覆盖已有共享文件前请确认已备份原内容"}

	case "local.upgrade.set_config":
		patch := map[string]any{}
		for _, key := range []string{"enabled", "channel", "mode", "check_interval_hours", "maintenance_window", "pinned_version"} {
			if v, ok := resolved.Args[key]; ok {
				patch[key] = v
			}
		}
		if len(patch) == 0 {
			return map[string]any{"error": "至少提供一个升级配置字段（enabled/channel/mode/check_interval_hours/maintenance_window/pinned_version）", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		if ch, ok := patch["channel"].(string); ok {
			ch = strings.ToLower(strings.TrimSpace(ch))
			if ch != "stable" && ch != "beta" && ch != "dev" {
				return map[string]any{"error": "channel 仅支持 stable、beta、dev", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
			}
		}
		if mode, ok := patch["mode"].(string); ok {
			mode = strings.ToLower(strings.TrimSpace(mode))
			if mode != "silent" && mode != "notify" && mode != "manual" {
				return map[string]any{"error": "mode 仅支持 silent、notify、manual", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
			}
		}
		cur, err := s.callLocalJSON(http.MethodGet, "/api/v1/upgrade/status", nil)
		if err != nil {
			cur = map[string]any{}
		}
		preStateVersion, preErr = s.computePreStateVersion(resolved, resolved.Args, targetIdentity, owner)
		if preErr != nil {
			return map[string]any{"error": preErr.Error(), "code": "preflight_failed", "action_id": resolved.ActionID}, true
		}
		previewData = map[string]any{
			"dry_run":      true,
			"preflight_ok": true,
			"current":      cur,
			"patch":        patch,
		}
		recoverySpec = map[string]any{"recoverable": true, "rollback_action_id": "local.upgrade.set_config", "rollback_hint": "可再次预览并确认恢复原自动更新策略"}

	case "local.upgrade.run":
		comp, ch, err := upgradeToolArgs(resolved.Args)
		if err != nil {
			return map[string]any{"error": err.Error(), "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		cur, _ := s.callLocalJSON(http.MethodGet, "/api/v1/upgrade/status", nil)
		preStateVersion, preErr = s.computePreStateVersion(resolved, resolved.Args, targetIdentity, owner)
		if preErr != nil {
			return map[string]any{"error": preErr.Error(), "code": "preflight_failed", "action_id": resolved.ActionID}, true
		}
		confirmFlag, _ := resolved.Args["confirm"].(bool)
		previewData = map[string]any{
			"dry_run":      true,
			"preflight_ok": true,
			"current":      cur,
			"component":    comp,
			"channel":      ch,
		}
		if !confirmFlag {
			previewData["error"] = "run_upgrade 会替换本机二进制并可能重启服务，请向用户确认后通过可信本机通道确认执行（confirm=true 参数不能独立授权）"
			previewIsError = true
		}
		recoverySpec = map[string]any{"recoverable": true, "next_tool": "get_upgrade_status", "rollback_hint": "升级后请核对版本与回滚观察状态"}

	case "local.node.claim":
		nodeID := strings.TrimSpace(anyToString(resolved.Args["node_id"]))
		token := strings.TrimSpace(anyToString(resolved.Args["token"]))
		vpnType := strings.ToLower(strings.TrimSpace(anyToString(resolved.Args["vpn_type"])))
		endpoint := strings.TrimSpace(anyToString(resolved.Args["endpoint"]))
		if nodeID == "" && token == "" {
			return map[string]any{"error": "node_id 或 token 必须提供其一", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		if nodeID != "" && token != "" {
			return map[string]any{"error": "node_id 与 token 不能同时传入", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		if nodeID != "" {
			if strings.HasPrefix(nodeID, "-") {
				return map[string]any{"error": fmt.Sprintf("node_id 不能以 - 开头: %q", nodeID), "code": "invalid_arguments", "action_id": resolved.ActionID}, true
			}
			if strings.ContainsAny(nodeID, "/\\ \t\n") {
				return map[string]any{"error": fmt.Sprintf("node_id 含非法字符: %q", nodeID), "code": "invalid_arguments", "action_id": resolved.ActionID}, true
			}
		}
		if token != "" {
			if strings.HasPrefix(token, "-") || !re64Hex.MatchString(token) {
				return map[string]any{"error": "token 必须为 64 位十六进制字符串", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
			}
		}
		if vpnType != "" && vpnType != "gnb" && vpnType != "wireguard" {
			return map[string]any{"error": "vpn_type 仅支持 gnb 或 wireguard", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		if endpoint != "" && strings.HasPrefix(endpoint, "-") {
			return map[string]any{"error": fmt.Sprintf("endpoint 非法: %q", endpoint), "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		if token == "" {
			if _, errObj := s.mcpRequireCredential(); errObj != nil {
				errObj["code"] = "unauthenticated"
				errObj["action_id"] = resolved.ActionID
				return errObj, true
			}
		}
		currentIdentity := s.readCurrentIdentitySummary()
		preStateVersion, preErr = s.computePreStateVersion(resolved, resolved.Args, targetIdentity, owner)
		if preErr != nil {
			return map[string]any{"error": preErr.Error(), "code": "preflight_failed", "action_id": resolved.ActionID}, true
		}
		msg := "node_claim 会切换本机活动节点身份（旧身份文件保留，可通过 config_use 切回）。"
		if token != "" {
			msg += "引导 token 路径还会重建该节点密钥：本机原有私钥将被替换、失效，旧设备与已同步旧公钥的对端会失联。"
		}
		msg += "请通过可信本机通道确认后执行认领。"
		previewData = map[string]any{
			"confirmation_required": true,
			"dry_run":               true,
			"preflight_ok":          true,
			"current_identity":      currentIdentity,
			"target_node_id":        nodeID,
			"using_bootstrap_token": token != "",
			"rebuilds_node_keys":    token != "",
			"recoverable_via":       "config_use",
			"message":               msg,
		}
		recoverySpec = map[string]any{"recoverable": true, "rollback_action_id": "local.config.use", "rollback_hint": "可通过 config_use 切回原节点身份"}

	case "local.config.use":
		mode := strings.ToLower(strings.TrimSpace(anyToString(resolved.Args["mode"])))
		if mode == "" {
			mode = "online"
		}
		if mode != "online" && mode != "local" {
			return map[string]any{"error": "mode 仅支持 online 或 local", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		tenantID := strings.TrimSpace(anyToString(resolved.Args["tenant_id"]))
		nodeID := strings.TrimSpace(anyToString(resolved.Args["node_id"]))
		if mode == "online" {
			if tenantID == "" || strings.HasPrefix(tenantID, "-") {
				return map[string]any{"error": "online 模式必须提供合法的 tenant_id", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
			}
			if nodeID != "" && (strings.HasPrefix(nodeID, "-") || strings.ContainsAny(nodeID, "/\\ \t\n")) {
				return map[string]any{"error": fmt.Sprintf("node_id 非法: %q", nodeID), "code": "invalid_arguments", "action_id": resolved.ActionID}, true
			}
		}
		currentIdentity := s.readCurrentIdentitySummary()
		preStateVersion, preErr = s.computePreStateVersion(resolved, resolved.Args, targetIdentity, owner)
		if preErr != nil {
			return map[string]any{"error": preErr.Error(), "code": "preflight_failed", "action_id": resolved.ActionID}, true
		}
		previewData = map[string]any{
			"dry_run":          true,
			"preflight_ok":     true,
			"current_identity": currentIdentity,
			"mode":             mode,
			"tenant_id":        tenantID,
			"node_id":          nodeID,
		}
		recoverySpec = map[string]any{"recoverable": true, "rollback_action_id": "local.config.use", "rollback_hint": "可再次预览并确认切回原节点上下文"}

	case "local.gateway_proxy.set":
		enabled, ok := resolved.Args["enabled"].(bool)
		if !ok {
			return map[string]any{"error": "enabled (boolean) 必填", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		role := strings.ToLower(strings.TrimSpace(anyToString(resolved.Args["role"])))
		if role == "" {
			role = "client"
		}
		if role != "client" && role != "server" && role != "both" {
			return map[string]any{"error": "role 仅支持 client、server 或 both", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		region := strings.ToLower(strings.TrimSpace(anyToString(resolved.Args["region"])))
		if region == "" {
			region = "domestic"
		}
		if region != "domestic" && region != "international" {
			return map[string]any{"error": "region 仅支持 domestic 或 international", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		policyMode := strings.ToLower(strings.TrimSpace(anyToString(resolved.Args["policy"])))
		if policyMode == "" {
			policyMode = "blacklist"
		}
		if policyMode != "blacklist" && policyMode != "whitelist" {
			return map[string]any{"error": "policy 仅支持 blacklist 或 whitelist", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		var exits []map[string]any
		if rawList, ok := resolved.Args["exit_node_ids"].([]any); ok {
			for _, item := range rawList {
				nid := strings.TrimSpace(anyToString(item))
				if nid == "" {
					continue
				}
				if !reSafeNodeID.MatchString(nid) {
					return map[string]any{"error": "exit_node_ids 包含非法节点 ID: " + nid, "code": "invalid_arguments", "action_id": resolved.ActionID}, true
				}
				exits = append(exits, map[string]any{"node_id": nid, "weight": 100, "enabled": true})
			}
		}
		policyObj := map[string]any{"enabled": enabled, "role": role, "region": region, "policy": policyMode}
		if len(exits) > 0 {
			policyObj["exits"] = exits
		}
		cur, _ := s.callLocalJSON(http.MethodGet, "/api/v1/plugin/proxy", nil)
		preStateVersion, preErr = s.computePreStateVersion(resolved, resolved.Args, targetIdentity, owner)
		if preErr != nil {
			return map[string]any{"error": preErr.Error(), "code": "preflight_failed", "action_id": resolved.ActionID}, true
		}
		previewData = map[string]any{
			"dry_run":      true,
			"preflight_ok": true,
			"policy":       policyObj,
			"current":      cur,
			"message":      "预览模式：请通过可信本机通道确认后应用该旁路网关代理策略",
		}
		recoverySpec = map[string]any{"recoverable": true, "rollback_action_id": "local.gateway_proxy.set", "rollback_hint": "可再次预览并确认恢复原旁路网关策略"}

	case "network.monitor.configure":
		enabled, ok := resolved.Args["enabled"].(bool)
		if !ok {
			return map[string]any{"error": "enabled 必须是布尔值", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		n := &s.network
		n.historyMu.Lock()
		n.load()
		curPolicy := n.history.Policy
		n.historyMu.Unlock()
		p := monitorPolicy{
			Enabled: enabled,
			Minutes: intArg(resolved.Args, "interval_minutes", curPolicy.Minutes),
			Start:   intArg(resolved.Args, "quiet_start", curPolicy.Start),
			End:     intArg(resolved.Args, "quiet_end", curPolicy.End),
		}
		if p.Minutes < 15 || p.Minutes > 10080 || p.Start < 0 || p.Start > 23 || p.End < 0 || p.End > 23 {
			return map[string]any{"error": "巡检间隔应为 15 至 10080 分钟，静默小时应为 0 至 23", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		preStateVersion, preErr = s.computePreStateVersion(resolved, resolved.Args, targetIdentity, owner)
		if preErr != nil {
			return map[string]any{"error": preErr.Error(), "code": "preflight_failed", "action_id": resolved.ActionID}, true
		}
		previewData = map[string]any{
			"dry_run":        true,
			"preflight_ok":   true,
			"policy":         p,
			"current_policy": curPolicy,
			"message":        "确认修改本机定期只读巡检设置。",
		}
		recoverySpec = map[string]any{"recoverable": true, "rollback_action_id": "network.monitor.configure", "rollback_hint": "可再次预览并确认恢复原巡检策略"}

	case "network.history.clear":
		n := &s.network
		n.historyMu.Lock()
		n.load()
		count := len(n.history.Records)
		n.historyMu.Unlock()
		preStateVersion, preErr = s.computePreStateVersion(resolved, resolved.Args, targetIdentity, owner)
		if preErr != nil {
			return map[string]any{"error": preErr.Error(), "code": "preflight_failed", "action_id": resolved.ActionID}, true
		}
		previewData = map[string]any{
			"dry_run":      true,
			"preflight_ok": true,
			"count":        count,
			"message":      "确认删除本机巡检历史和通知。",
		}
		recoverySpec = map[string]any{"recoverable": false, "rollback_hint": "巡检历史删除后不可恢复"}

	case "network.task.cancel":
		taskID := strings.TrimSpace(anyToString(resolved.Args["task_id"]))
		status, ok := s.network.getTask(taskID, owner)
		if !ok {
			return map[string]any{"state": "interrupted", "reason": "任务已过期、服务已重启或调用方不匹配", "code": "task_not_found", "action_id": resolved.ActionID}, false
		}
		if status["state"] != "running" {
			return netArgs{"error": "任务已结束或正在取消，请刷新任务状态", "code": "task_inactive"}, true
		}
		preStateVersion, preErr = s.computePreStateVersion(resolved, resolved.Args, targetIdentity, owner)
		if preErr != nil {
			return map[string]any{"error": preErr.Error(), "code": "preflight_failed", "action_id": resolved.ActionID}, true
		}
		previewData = map[string]any{
			"dry_run":      true,
			"preflight_ok": true,
			"task_id":      taskID,
			"task_status":  status,
		}
		taskRef = taskID
		recoverySpec = map[string]any{"recoverable": false, "next_tool": "get_task_status", "rollback_hint": "取消后请通过 get_task_status 核对终态"}

	case "remote.upgrade.run":
		netOpID := strings.TrimSpace(anyToString(resolved.Args["operation_id"]))
		if netOpID != "" {
			netOp, ok := s.network.getOperation(netOpID, owner)
			if !ok {
				return map[string]any{"error": "操作已过期、正在执行或调用方不匹配，请勿重复提交", "code": "operation_not_found", "action_id": resolved.ActionID}, true
			}
			if netOp.state != "preview" {
				return map[string]any{"error": "目标不符或已提交，请查询原操作", "code": "invalid_operation_state", "action_id": resolved.ActionID}, true
			}
			if resolved.Args["target"] != nil && anyToString(resolved.Args["target"]) != netOp.target {
				return map[string]any{"error": "目标不符或已提交，请查询原操作", "code": "target_device_mismatch", "action_id": resolved.ActionID}, true
			}
			if intArg(resolved.Args, "port", netOp.port) != netOp.port {
				return map[string]any{"error": "目标不符或已提交，请查询原操作", "code": "target_device_mismatch", "action_id": resolved.ActionID}, true
			}
			targetIdentity = fmt.Sprintf("remote:ssh:%s:%d", strings.ToLower(netOp.target), netOp.port)
			if netOp.before.Node != "" {
				targetIdentity += "#node=" + netOp.before.Node
			}
			storedArgs["node_id"] = netOp.before.Node
			storedArgs["operation_id"] = netOp.id
			storedArgs["target"] = netOp.target
			storedArgs["port"] = netOp.port
			storedArgs["component"] = netOp.component
			storedArgs["channel"] = netOp.channel
			paramsDigest, _ = computeNormalizedParamsDigest(resolved, storedArgs)
			preStateVersion, preErr = s.computePreStateVersion(resolved, storedArgs, targetIdentity, owner)
			if preErr != nil {
				return map[string]any{"error": preErr.Error(), "code": "preflight_failed", "action_id": resolved.ActionID}, true
			}
			taskRef = netOp.id
			planID = netOp.before.Plan
			previewData = map[string]any{
				"dry_run":              true,
				"preflight_ok":         true,
				"network_operation_id": netOp.id,
				"target":               netOp.target,
				"port":                 netOp.port,
				"component":            netOp.component,
				"channel":              netOp.channel,
				"node_id":              netOp.before.Node,
				"version":              netOp.before.Version,
				"target_version":       netOp.before.Target,
			}
		} else {
			previewArgs := cloneAnyMap(resolved.Args)
			previewArgs["confirm"] = false
			previewArgs["_owner"] = owner
			rawOut, isErr := s.operationCall("remote_upgrade", previewArgs)
			if isErr {
				return rawOut, true
			}
			m, _ := rawOut.(netArgs)
			if m != nil && (m["state"] == "current" || strArg(m, "operation_id") == "") {
				return m, false
			}
			netOpID = strArg(m, "operation_id")
			netOp, ok := s.network.getOperation(netOpID, owner)
			if !ok {
				return map[string]any{"error": "未能建立远端升级计划", "code": "preflight_failed", "action_id": resolved.ActionID}, true
			}
			targetIdentity = fmt.Sprintf("remote:ssh:%s:%d", strings.ToLower(netOp.target), netOp.port)
			if netOp.before.Node != "" {
				targetIdentity += "#node=" + netOp.before.Node
			}
			storedArgs["node_id"] = netOp.before.Node
			storedArgs["operation_id"] = netOp.id
			storedArgs["target"] = netOp.target
			storedArgs["port"] = netOp.port
			storedArgs["component"] = netOp.component
			storedArgs["channel"] = netOp.channel
			paramsDigest, _ = computeNormalizedParamsDigest(resolved, storedArgs)
			preStateVersion, preErr = s.computePreStateVersion(resolved, storedArgs, targetIdentity, owner)
			if preErr != nil {
				return map[string]any{"error": preErr.Error(), "code": "preflight_failed", "action_id": resolved.ActionID}, true
			}
			taskRef = netOp.id
			planID = netOp.before.Plan
			previewData = cloneAnyMap(m)
			previewData["network_operation_id"] = netOp.id
		}
		recoverySpec = map[string]any{"recoverable": true, "rollback_action_id": "network.operation.rollback", "next_tool": "verify_operation", "rollback_hint": "升级排队后请通过 verify_operation 核验版本与身份连续性"}

	case "network.operation.rollback":
		netOpID := strings.TrimSpace(anyToString(resolved.Args["operation_id"]))
		netOp, ok := s.network.getOperation(netOpID, owner)
		if !ok {
			return map[string]any{"error": "操作已过期、正在执行或调用方不匹配，请勿重复提交", "code": "operation_not_found", "action_id": resolved.ActionID}, true
		}
		previewArgs := cloneAnyMap(resolved.Args)
		previewArgs["confirm"] = false
		previewArgs["_owner"] = owner
		rawOut, isErr := s.operationCall("rollback_operation", previewArgs)
		if isErr {
			return rawOut, true
		}
		netOp, ok = s.network.getOperation(netOpID, owner)
		if !ok {
			return map[string]any{"error": "操作已过期或调用方不匹配", "code": "operation_not_found", "action_id": resolved.ActionID}, true
		}
		targetIdentity = fmt.Sprintf("network:rollback=%s", netOp.id)
		if netOp.target != "" {
			storedArgs["target"] = netOp.target
			storedArgs["port"] = netOp.port
			targetIdentity = fmt.Sprintf("remote:ssh:%s:%d", strings.ToLower(netOp.target), netOp.port)
			if netOp.before.Node != "" {
				targetIdentity += "#node=" + netOp.before.Node
			}
		}
		storedArgs["node_id"] = netOp.before.Node
		storedArgs["operation_id"] = netOp.id
		paramsDigest, _ = computeNormalizedParamsDigest(resolved, storedArgs)
		preStateVersion, preErr = s.computePreStateVersion(resolved, storedArgs, targetIdentity, owner)
		if preErr != nil {
			return map[string]any{"error": preErr.Error(), "code": "preflight_failed", "action_id": resolved.ActionID}, true
		}
		taskRef = netOp.id
		parentOperationID = netOp.id
		planID = netOp.rollbackPlan
		previewData = cloneAnyMap(rawOut.(netArgs))
		previewData["network_operation_id"] = netOp.id
		recoverySpec = map[string]any{"recoverable": false, "next_tool": "verify_operation", "rollback_hint": "恢复执行后请通过 verify_operation 核对恢复结果"}

	case "network.tuning.apply":
		action := strings.ToLower(strings.TrimSpace(strArg(resolved.Args, "action")))
		meta, ok := validTuningActions[action]
		if !ok {
			return map[string]any{"error": fmt.Sprintf("不支持的调优动作 %q（仅允许白名单动作：enable_bbr / enable_pmtu_probing / disable_gro / enable_mss_clamp / enable_ip_forward / apply_routes / restart_gnb / restart_mynetd）", action), "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		target := strings.TrimSpace(strArg(resolved.Args, "target"))
		scope := strings.ToLower(strings.TrimSpace(strArg(resolved.Args, "scope")))
		if scope == "" {
			if target != "" {
				scope = "remote"
			} else {
				scope = "local"
			}
		}
		if scope != "local" && scope != "remote" {
			return map[string]any{"error": "scope 仅支持 local 或 remote", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		transport := strings.ToLower(strings.TrimSpace(strArg(resolved.Args, "transport")))
		if transport == "" {
			transport = "ssh"
		}
		port := intArg(resolved.Args, "port", 22)
		if port <= 0 || port > 65535 {
			return map[string]any{"error": "port 必须在 1..65535 之间", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		iface := strings.TrimSpace(strArg(resolved.Args, "iface"))
		if meta.NeedsIface && iface == "" {
			return map[string]any{"error": fmt.Sprintf("%s 必须提供合法的网卡名 iface（例如 eth0）", action), "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		if iface != "" && !ifaceNamePattern.MatchString(iface) {
			return map[string]any{"error": fmt.Sprintf("网卡名 iface %q 格式不合法", iface), "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		if action == "enable_mss_clamp" && iface == "" {
			iface = "gnb_tun"
		}
		if scope == "remote" {
			if target == "" {
				return map[string]any{"error": "scope=remote 时必须提供 target（user@host 或 OrbStack 虚拟机名）", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
			}
			if err := validateRemoteTarget(transport, target); err != nil {
				return map[string]any{"error": err.Error(), "code": "invalid_arguments", "action_id": resolved.ActionID}, true
			}
		}
		if resolved.Args["operation_id"] != nil && (action != "enable_pmtu_probing" || scope != "local") {
			return map[string]any{"error": "操作号仅适用于已预览的本机 PMTU 设置", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		if action == "enable_pmtu_probing" && scope == "local" {
			s.network.tuningMu.Lock()
			var rawOut any
			var isErr bool
			if opID := strings.TrimSpace(strArg(resolved.Args, "operation_id")); opID != "" {
				netOp, ok := s.network.getOperation(opID, owner)
				if !ok || netOp.kind != "pmtu" {
					s.network.tuningMu.Unlock()
					return map[string]any{"error": "请先生成本机调优预览", "code": "operation_not_found", "action_id": resolved.ActionID}, true
				}
				rawOut, isErr = s.previewTuning(resolved.Args, &pmtuSnapshot{setting: netOp.tuning.setting, config: netOp.tuning.config})
			} else {
				rawOut, isErr = s.previewTuning(resolved.Args, &pmtuSnapshot{setting: probeSetting, config: probeConfig})
			}
			s.network.tuningMu.Unlock()
			if isErr {
				return rawOut, true
			}
			m := rawOut.(netArgs)
			netOpID := strArg(m, "operation_id")
			storedArgs["operation_id"] = netOpID
			storedArgs["action"] = action
			storedArgs["scope"] = "local"
			paramsDigest, _ = computeNormalizedParamsDigest(resolved, storedArgs)
			preStateVersion, preErr = s.computePreStateVersion(resolved, storedArgs, targetIdentity, owner)
			if preErr != nil {
				return map[string]any{"error": preErr.Error(), "code": "preflight_failed", "action_id": resolved.ActionID}, true
			}
			taskRef = netOpID
			planID = netOpID
			previewData = cloneAnyMap(m)
			previewData["network_operation_id"] = netOpID
		} else {
			cmdPreview, _ := buildWhitelistedTuningScript(action, iface)
			rollback := strings.ReplaceAll(meta.RollbackCmd, "<iface>", iface)
			storedArgs["action"] = action
			storedArgs["scope"] = scope
			storedArgs["transport"] = transport
			storedArgs["port"] = port
			if iface != "" {
				storedArgs["iface"] = iface
			}
			paramsDigest, _ = computeNormalizedParamsDigest(resolved, storedArgs)
			preStateVersion, preErr = s.computePreStateVersion(resolved, storedArgs, targetIdentity, owner)
			if preErr != nil {
				return map[string]any{"error": preErr.Error(), "code": "preflight_failed", "action_id": resolved.ActionID}, true
			}
			previewData = map[string]any{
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
				"message":          "已生成白名单调优预检方案（尚未修改系统）。请通过可信本机通道确认后执行。",
			}
		}
		recoverySpec = map[string]any{"recoverable": true, "rollback_action_id": "network.operation.rollback", "rollback_hint": meta.RollbackCmd}

	case "remote.deploy.node", "remote.gateway.set_dns", "remote.deploy.openwrt":
		m, err := s.remoteAssistantProbe(resolved, resolved.Args)
		if err != nil {
			return map[string]any{"error": err.Error(), "code": "preflight_failed"}, true
		}
		previewData = cloneAnyMap(m)
		if m["needs_input"] == true {
			opState = OpStateNeedsInput
		} else if m["preflight_ok"] != true {
			opState = OpStateFailed
		}
		preStateVersion = remoteAssistantVersion(targetIdentity, m)
		recoverySpec = map[string]any{"recoverable": false, "rollback_hint": "请核对远端配置、连接及备份后再决定恢复方式"}
	case "cloud.node.create":
		if _, errObj := s.mcpRequireCredential(); errObj != nil {
			errObj["code"] = "unauthenticated"
			errObj["action_id"] = resolved.ActionID
			return errObj, true
		}
		nodeName := strings.TrimSpace(anyToString(resolved.Args["node_name"]))
		if len([]rune(nodeName)) < 3 {
			return map[string]any{"error": "node_name 必填且至少 3 个字符", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		vpnType := strings.ToLower(strings.TrimSpace(anyToString(resolved.Args["vpn_type"])))
		if vpnType == "" {
			vpnType = "gnb"
		}
		if vpnType != "gnb" && vpnType != "wireguard" {
			return map[string]any{"error": "vpn_type 仅支持 gnb 或 wireguard", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		preStateVersion, preErr = s.computePreStateVersion(resolved, resolved.Args, targetIdentity, owner)
		if preErr != nil {
			return map[string]any{"error": preErr.Error(), "code": "preflight_failed", "action_id": resolved.ActionID}, true
		}
		previewData = map[string]any{
			"dry_run":      true,
			"preflight_ok": true,
			"node_name":    nodeName,
			"vpn_type":     vpnType,
			"description":  strings.TrimSpace(anyToString(resolved.Args["description"])),
		}
		recoverySpec = map[string]any{"recoverable": false, "rollback_hint": "创建后可在云端控制台管理或删除该节点"}

	case "cloud.node.issue_claim_token":
		if _, errObj := s.mcpRequireCredential(); errObj != nil {
			errObj["code"] = "unauthenticated"
			errObj["action_id"] = resolved.ActionID
			return errObj, true
		}
		nodeID := strings.TrimSpace(anyToString(resolved.Args["node_id"]))
		if !reNodeIDDigits.MatchString(nodeID) {
			return map[string]any{"error": "node_id 必填且为纯数字（后端路由只接受数字 ID）", "code": "invalid_arguments", "action_id": resolved.ActionID}, true
		}
		preStateVersion, preErr = s.computePreStateVersion(resolved, resolved.Args, targetIdentity, owner)
		if preErr != nil {
			return map[string]any{"error": preErr.Error(), "code": "preflight_failed", "action_id": resolved.ActionID}, true
		}
		previewData = map[string]any{
			"dry_run":                 true,
			"preflight_ok":            true,
			"node_id":                 nodeID,
			"expires_note":            "一次性凭证：10 分钟内单次有效，认领后立即失效；不含账号登录态",
			"sensitive_output_fields": []string{"claim_token"},
		}
		recoverySpec = map[string]any{"recoverable": false, "rollback_hint": "凭证 10 分钟内单次有效，过期自动失效"}

	case "help.kb.contribute":
		previewArgs := cloneAnyMap(resolved.Args)
		previewArgs["confirm"] = false
		rawOut, isErr := s.mcpContributeKBCase(previewArgs)
		if isErr {
			return rawOut, true
		}
		m := rawOut.(map[string]any)
		previewData = cloneAnyMap(m)
		preStateVersion, preErr = s.computePreStateVersion(resolved, resolved.Args, targetIdentity, owner)
		if preErr != nil {
			return map[string]any{"error": preErr.Error(), "code": "preflight_failed", "action_id": resolved.ActionID}, true
		}
		extraEvidence = map[string]any{
			"markdown_sha256": hashCanonicalJSON(strArg(m, "redacted_markdown")),
			"slug":            strArg(m, "slug"),
		}
		recoverySpec = map[string]any{"recoverable": true, "rollback_hint": "可删除本机 kb_contributions 下对应文件"}

	default:
		return map[string]any{"error": fmt.Sprintf("动作 %s 不支持本机 MCP 预览", resolved.ActionID), "code": "unsupported_action", "action_id": resolved.ActionID}, true
	}

	if preStateVersion == "" {
		preStateVersion = hashCanonicalJSON(map[string]any{"target": targetIdentity, "action": resolved.ActionID})
	}

	evidence := map[string]any{
		"action_id":                resolved.ActionID,
		"action_version":           resolved.Definition.ActionVersion,
		"target_identity":          targetIdentity,
		"normalized_params_digest": paramsDigest,
		"pre_state_version":        preStateVersion,
		"preflight":                sanitizeOperationEvidence(previewData),
	}
	for k, v := range extraEvidence {
		evidence[k] = sanitizeOperationEvidence(v)
	}

	op := &AssistantOperation{
		SchemaVersion:          assistantOperationSchemaVersion,
		OperationID:            networkID(),
		Revision:               1,
		ActorID:                actorID,
		SessionID:              sessionID,
		TargetIdentity:         targetIdentity,
		ActionID:               resolved.ActionID,
		ActionVersion:          resolved.Definition.ActionVersion,
		NormalizedParamsDigest: paramsDigest,
		PreStateVersion:        preStateVersion,
		PlanID:                 planID,
		ExpiresAt:              now.Add(defaultPreviewTTL),
		State:                  opState,
		TaskRef:                taskRef,
		ParentOperationID:      parentOperationID,
		RedactedEvidence:       evidence,
		RecoverySpec:           recoverySpec,
		CreatedAt:              now,
		UpdatedAt:              now,
		owner:                  owner,
		storedArgs:             storedArgs,
		installerDigest:        strArg(previewData, "installer_sha256"),
	}

	mgr := s.opManager()
	mgr.mu.Lock()
	mgr.prune(now)
	defer mgr.mu.Unlock()
	if pctx.externalLocal && pctx.source == "mcp" && op.ActionID == "remote.upgrade.run" && op.State == OpStateAwaitingConfirmation && previewData["component"] == "agent" && taskRef != "" && strArg(resolved.Args, "operation_id") == "" && resolved.Args["confirm"] != true {
		for _, other := range mgr.ops {
			if other.desktopPending && other.TargetIdentity == op.TargetIdentity && (other.State == OpStateAwaitingConfirmation || other.State == OpStateRunning || other.State == OpStateVerifying) {
				return netArgs{"error": "此设备已有待确认或执行中的升级，请查看原操作", "code": "upgrade_in_progress"}, true
			}
		}
		op.desktopPending = true
		select {
		case mgr.desktopWake <- struct{}{}:
		default:
		}
	}
	mgr.ops[op.OperationID] = op

	// 组装仅预览响应：绝不返回 confirmation_nonce 或本机授权凭据。
	out := cloneAnyMap(previewData)
	out["dry_run"] = true
	out["preview_only"] = true
	out["confirmation_required"] = true
	out["trusted_confirmation_required"] = true
	if op.desktopPending {
		out["desktop_confirmation_requested"] = true
		out["desktop_listening"] = now.Sub(mgr.desktopSeen) < 30*time.Second
		if out["desktop_listening"] == false {
			out["desktop_hint"] = "请打开正式版 MyNet Desktop。若未弹窗，请在托盘检查 MCP 升级确认授权。"
		}
	}
	out["operation_id"] = op.OperationID
	out["revision"] = op.Revision
	out["state"] = string(op.State)
	out["action_id"] = op.ActionID
	out["action_version"] = op.ActionVersion
	out["target_identity"] = op.TargetIdentity
	out["normalized_params_digest"] = op.NormalizedParamsDigest
	out["pre_state_version"] = op.PreStateVersion
	out["confirmation_policy"] = string(resolved.Definition.ConfirmationPolicy)
	out["risk_level"] = string(resolved.Definition.RiskLevel)
	out["expires_at"] = op.ExpiresAt.UTC().Format(time.RFC3339)
	if op.PlanID != "" {
		out["plan_id"] = op.PlanID
	}
	if op.TaskRef != "" {
		out["task_ref"] = op.TaskRef
	}
	if op.ParentOperationID != "" {
		out["parent_operation_id"] = op.ParentOperationID
	}
	if _, hasErr := out["error"]; !hasErr {
		if _, hasMsg := out["message"]; !hasMsg {
			out["message"] = "已生成只读预检预览（未执行任何写入）。外部 /mcp 与 confirm=true 参数不能独立授权，请在可信本机端完成用户确认后执行。"
		}
	}
	return out, previewIsError
}

func (s *Server) executeAuthorizedMCPWriteTool(resolved ActionResolution, args map[string]any) (any, bool) {
	execArgs := cloneAnyMap(args)
	execArgs["confirm"] = true
	if networkTool(resolved.ToolName) {
		return s.networkCall(resolved.ToolName, execArgs)
	}
	switch resolved.ToolName {
	case "set_local_acceleration":
		enabled, ok := execArgs["enabled"].(bool)
		if !ok {
			return map[string]any{"error": "enabled (boolean) required"}, true
		}
		currentRaw, err := s.callLocalJSON(http.MethodGet, "/api/v1/acceleration", nil)
		if err != nil {
			currentRaw = map[string]any{}
		}
		cfg, _ := currentRaw.(map[string]any)
		if cfg == nil {
			cfg = map[string]any{}
		}
		dnsEnabled := false
		if enabled {
			if v, has := execArgs["dns_enabled"].(bool); has {
				dnsEnabled = v
			} else if cur, has := cfg["dns_enabled"].(bool); has {
				dnsEnabled = cur
			} else {
				dnsEnabled = true
			}
		}
		cfg["enabled"] = enabled
		cfg["dns_enabled"] = dnsEnabled
		if _, err := s.callLocalJSON(http.MethodPut, "/api/v1/acceleration", cfg); err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		if _, err := s.callLocalJSON(http.MethodPost, "/api/v1/acceleration/apply", map[string]any{}); err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		return map[string]any{
			"success":     true,
			"enabled":     enabled,
			"dns_enabled": dnsEnabled,
			"message":     "本机加速配置已保存并应用",
		}, false

	case "set_local_utc_relay":
		enabled, ok := execArgs["enabled"].(bool)
		if !ok {
			return map[string]any{"error": "enabled (boolean) required"}, true
		}
		data, err := s.callLocalJSON(http.MethodPut, "/api/v1/utc/relay/toggle", map[string]any{"enabled": enabled})
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		return map[string]any{"success": true, "enabled": enabled, "data": data}, false

	case "run_local_repair":
		actionID, _ := execArgs["action_id"].(string)
		argv, ok := mcpRepairActionArgv[strings.TrimSpace(actionID)]
		if !ok {
			return map[string]any{"error": "unsupported repair action_id: " + actionID}, true
		}
		res, isErr := s.runMCPOps(argv)
		if isErr {
			return res, true
		}
		return map[string]any{"success": true, "action_id": actionID, "result": res}, false

	case "mynet_manage_exit_domains":
		action := strings.TrimSpace(strings.ToLower(anyToString(execArgs["action"])))
		if action != "add" && action != "remove" {
			return map[string]any{"error": "action must be list, add, or remove"}, true
		}
		batch := extractDomainBatch(execArgs)
		if len(batch.Valid) == 0 {
			return map[string]any{"error": "domain or domains is required for add/remove", "invalid_domains": batch.Invalid}, true
		}
		currentRaw, err := s.callLocalJSON(http.MethodGet, "/api/v1/acceleration", nil)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		cfg, _ := currentRaw.(map[string]any)
		if cfg == nil {
			cfg = map[string]any{}
		}
		existing := toStringSlice(cfg["custom_domains"])
		diff := computeDomainDiff(action, existing, batch)
		cfg["custom_domains"] = diff.Resulting
		if _, err := s.callLocalJSON(http.MethodPut, "/api/v1/acceleration", cfg); err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		return map[string]any{
			"success":         true,
			"action":          action,
			"domain":          batch.Valid[0],
			"domains":         batch.Valid,
			"added_domains":   diff.Added,
			"removed_domains": diff.Removed,
			"ignored_domains": diff.Ignored,
			"invalid_domains": diff.Invalid,
			"custom_domains":  diff.Resulting,
		}, false

	case "mynet_write_share_file":
		cfg := s.readLocalShareConfig()
		if !cfg.Enabled {
			return map[string]any{"error": "本机共享文件夹未开启，拒绝写入"}, true
		}
		rel, _ := execArgs["path"].(string)
		content, _ := execArgs["content"].(string)
		if strings.TrimSpace(rel) == "" {
			return map[string]any{"error": "path is required"}, true
		}
		if len(content) > 64*1024 {
			return map[string]any{"error": "content exceeds 64KB limit"}, true
		}
		target, err := safeSharePath(cfg.Path, rel)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		return map[string]any{"success": true, "path": rel, "bytes": len(content)}, false

	case "set_upgrade_config":
		patch := map[string]any{}
		for _, key := range []string{"enabled", "channel", "mode", "check_interval_hours", "maintenance_window", "pinned_version"} {
			if v, ok := execArgs[key]; ok {
				patch[key] = v
			}
		}
		if len(patch) == 0 {
			return map[string]any{"error": "至少提供一个升级配置字段（enabled/channel/mode/check_interval_hours/maintenance_window/pinned_version）"}, true
		}
		data, err := s.callLocalJSON(http.MethodPut, "/api/v1/upgrade/config", patch)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		return map[string]any{"success": true, "data": data}, false

	case "apply_network_tuning":
		return s.mcpApplyNetworkTuning(execArgs)
	case "run_upgrade":
		comp, ch, err := upgradeToolArgs(execArgs)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		body := map[string]any{}
		if ch != "" {
			body["channel"] = ch
		}
		if comp != "" {
			body["component"] = comp
		}
		data, err := s.callLocalJSON(http.MethodPost, "/api/v1/upgrade/run", body)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		if status, ok := data.(map[string]any); ok && status["last_result"] == "agent_queued" {
			return map[string]any{"success": true, "data": data, "queued": true, "completed": false, "next_tool": "get_upgrade_status", "message": "Agent 已排队，重连后核对版本；其余组件需另行检查。"}, false
		}
		return map[string]any{"success": true, "data": data}, false

	default:
		if out, isErr, handled := s.executeMCPLifecycleTool(resolved.ToolName, execArgs); handled {
			return out, isErr
		}
		if out, isErr, handled := s.executeMCPRemoteOpsTool(resolved.ToolName, execArgs); handled {
			return out, isErr
		}
		if out, isErr, handled := s.executeMCPKBTroubleshootTool(resolved.ToolName, execArgs); handled {
			return out, isErr
		}
		return map[string]any{"error": "unknown tool: " + resolved.ToolName, "code": "unknown_action", "action_id": resolved.ActionID}, true
	}
}

func (s *Server) verifyOperationReadback(op *AssistantOperation, execOut any, execErr bool) (bool, OperationState, map[string]any) {
	if execErr {
		return false, OpStateFailed, map[string]any{"verified": false, "reason": "execution_failed"}
	}
	outMap, _ := execOut.(map[string]any)
	if outMap == nil {
		if na, ok := execOut.(netArgs); ok {
			outMap = na
		}
	}

	switch op.ActionID {
	case "local.accel.toggle":
		wantEnabled, _ := op.storedArgs["enabled"].(bool)
		cur, err := s.callLocalJSON(http.MethodGet, "/api/v1/acceleration", nil)
		if err != nil {
			return false, OpStateUnknown, map[string]any{"verified": false, "error": err.Error()}
		}
		cfg, _ := cur.(map[string]any)
		gotEnabled, _ := cfg["enabled"].(bool)
		if gotEnabled != wantEnabled {
			return false, OpStateUnknown, map[string]any{"verified": false, "expected_enabled": wantEnabled, "actual_enabled": gotEnabled}
		}
		if wantDNS, has := op.storedArgs["dns_enabled"].(bool); has && wantEnabled {
			gotDNS, _ := cfg["dns_enabled"].(bool)
			if gotDNS != wantDNS {
				return false, OpStatePartial, map[string]any{"verified": false, "expected_dns_enabled": wantDNS, "actual_dns_enabled": gotDNS}
			}
		}
		return true, OpStateSucceeded, map[string]any{"verified": true, "enabled": gotEnabled, "dns_enabled": cfg["dns_enabled"]}

	case "local.accel.domains.manage":
		action := strings.ToLower(strings.TrimSpace(anyToString(op.storedArgs["action"])))
		batch := extractDomainBatch(op.storedArgs)
		cur, err := s.callLocalJSON(http.MethodGet, "/api/v1/acceleration", nil)
		if err != nil {
			return false, OpStateUnknown, map[string]any{"verified": false, "error": err.Error()}
		}
		cfg, _ := cur.(map[string]any)
		domains := toStringSlice(cfg["custom_domains"])
		currentSet := map[string]bool{}
		for _, d := range domains {
			n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
			if n != "" {
				currentSet[n] = true
			}
		}
		for _, target := range batch.Valid {
			present := currentSet[target]
			if (action == "add" && !present) || (action == "remove" && present) {
				return false, OpStateUnknown, map[string]any{"verified": false, "action": action, "domain": target, "domains": batch.Valid, "present": present}
			}
		}
		firstDom := ""
		if len(batch.Valid) > 0 {
			firstDom = batch.Valid[0]
		}
		return true, OpStateSucceeded, map[string]any{"verified": true, "action": action, "domain": firstDom, "domains": batch.Valid, "custom_domains": domains}

	case "local.utc_relay.toggle":
		wantEnabled, _ := op.storedArgs["enabled"].(bool)
		cur, err := s.callLocalJSON(http.MethodGet, "/api/v1/utc/relay/status", nil)
		if err != nil {
			return false, OpStateUnknown, map[string]any{"verified": false, "error": err.Error()}
		}
		m, _ := cur.(map[string]any)
		gotEnabled, _ := m["enabled"].(bool)
		if gotEnabled != wantEnabled {
			return false, OpStateUnknown, map[string]any{"verified": false, "expected_enabled": wantEnabled, "actual_enabled": gotEnabled}
		}
		return true, OpStateSucceeded, map[string]any{"verified": true, "enabled": gotEnabled, "running": m["running"]}

	case "local.repair.run", "local.repair.apply_config", "local.repair.refresh_routes", "local.repair.restart_gnb", "local.repair.restart_wireguard":
		statusData, err := s.callLocalJSON(http.MethodGet, "/api/v1/status", nil)
		if err != nil {
			return false, OpStatePartial, map[string]any{"verified": false, "error": err.Error()}
		}
		return true, OpStateSucceeded, map[string]any{"verified": true, "status": statusData}

	case "local.share.write":
		cfg := s.readLocalShareConfig()
		rel := strings.TrimSpace(anyToString(op.storedArgs["path"]))
		content, _ := op.storedArgs["content"].(string)
		target, err := safeSharePath(cfg.Path, rel)
		if err != nil {
			return false, OpStateUnknown, map[string]any{"verified": false, "error": err.Error()}
		}
		raw, err := os.ReadFile(target)
		if err != nil {
			return false, OpStateUnknown, map[string]any{"verified": false, "error": err.Error()}
		}
		if string(raw) != content {
			return false, OpStateUnknown, map[string]any{"verified": false, "reason": "content_mismatch"}
		}
		return true, OpStateSucceeded, map[string]any{"verified": true, "path": rel, "bytes": len(raw)}

	case "local.upgrade.set_config":
		cur, err := s.callLocalJSON(http.MethodGet, "/api/v1/upgrade/status", nil)
		if err != nil {
			return false, OpStateUnknown, map[string]any{"verified": false, "error": err.Error()}
		}
		m, _ := cur.(map[string]any)
		for _, key := range []string{"enabled", "channel", "mode", "check_interval_hours", "maintenance_window", "pinned_version"} {
			if want, ok := op.storedArgs[key]; ok {
				if fmt.Sprint(m[key]) != fmt.Sprint(want) {
					return false, OpStateUnknown, map[string]any{"verified": false, "field": key, "expected": want, "actual": m[key]}
				}
			}
		}
		return true, OpStateSucceeded, map[string]any{"verified": true, "channel": m["channel"], "mode": m["mode"], "enabled": m["enabled"]}

	case "local.upgrade.run":
		if outMap != nil && outMap["queued"] == true {
			return false, OpStatePartial, map[string]any{"verified": false, "queued": true, "next_tool": "get_upgrade_status"}
		}
		cur, err := s.callLocalJSON(http.MethodGet, "/api/v1/upgrade/status", nil)
		if err != nil {
			return false, OpStateUnknown, map[string]any{"verified": false, "error": err.Error()}
		}
		m, _ := cur.(map[string]any)
		if m["last_result"] == "agent_queued" {
			return false, OpStatePartial, map[string]any{"verified": false, "queued": true, "next_tool": "get_upgrade_status"}
		}
		return true, OpStateSucceeded, map[string]any{"verified": true, "current_version": m["current_version"], "last_result": m["last_result"]}

	case "local.node.claim":
		curID := s.readCurrentIdentitySummary()
		return true, OpStateSucceeded, map[string]any{"verified": true, "current_identity": curID}

	case "local.config.use":
		wantMode := strings.ToLower(strings.TrimSpace(anyToString(op.storedArgs["mode"])))
		if wantMode == "" {
			wantMode = "online"
		}
		curID := s.readCurrentIdentitySummary()
		gotMode := strings.ToLower(strings.TrimSpace(anyToString(curID["mode"])))
		if gotMode != "" && gotMode != "unknown" && gotMode != wantMode {
			return false, OpStateUnknown, map[string]any{"verified": false, "expected_mode": wantMode, "actual_mode": gotMode}
		}
		return true, OpStateSucceeded, map[string]any{"verified": true, "current_identity": curID}

	case "local.gateway_proxy.set":
		cur, err := s.callLocalJSON(http.MethodGet, "/api/v1/plugin/proxy", nil)
		if err != nil {
			return false, OpStateUnknown, map[string]any{"verified": false, "error": err.Error()}
		}
		m, _ := cur.(map[string]any)
		localObj, _ := m["local"].(map[string]any)
		if localObj == nil {
			localObj = m
		}
		if wantEnabled, ok := op.storedArgs["enabled"].(bool); ok {
			if gotEnabled, ok2 := localObj["enabled"].(bool); ok2 && gotEnabled != wantEnabled {
				return false, OpStateUnknown, map[string]any{"verified": false, "expected_enabled": wantEnabled, "actual_enabled": gotEnabled}
			}
		}
		return true, OpStateSucceeded, map[string]any{"verified": true, "proxy": cur}

	case "network.monitor.configure":
		n := &s.network
		n.historyMu.Lock()
		n.load()
		p := n.history.Policy
		n.historyMu.Unlock()
		if wantEnabled, ok := op.storedArgs["enabled"].(bool); ok && p.Enabled != wantEnabled {
			return false, OpStateUnknown, map[string]any{"verified": false, "expected_enabled": wantEnabled, "actual_enabled": p.Enabled}
		}
		return true, OpStateSucceeded, map[string]any{"verified": true, "policy": p}

	case "network.history.clear":
		n := &s.network
		n.historyMu.Lock()
		n.load()
		remaining := len(n.history.Records)
		n.historyMu.Unlock()
		if remaining != 0 {
			return false, OpStateUnknown, map[string]any{"verified": false, "remaining": remaining}
		}
		return true, OpStateSucceeded, map[string]any{"verified": true, "remaining": 0}

	case "network.task.cancel":
		status, ok := s.network.getTask(strArg(op.storedArgs, "task_id"), op.owner)
		if !ok {
			return false, OpStateUnknown, map[string]any{"verified": false, "reason": "task_missing"}
		}
		st := strArg(status, "state")
		if st != "cancelling" && st != "cancelled" {
			return false, OpStateUnknown, map[string]any{"verified": false, "state": st}
		}
		return true, OpStateSucceeded, map[string]any{"verified": true, "state": st}

	case "remote.upgrade.run":
		st := strArg(outMap, "state")
		if st == "verified" {
			return true, OpStateSucceeded, map[string]any{"verified": true, "state": st, "operation_id": outMap["operation_id"]}
		}
		// 排队或未知状态绝不报完成，保留 partial 并指引 verify_operation。
		return false, OpStatePartial, map[string]any{"verified": false, "state": st, "next_tool": "verify_operation", "operation_id": outMap["operation_id"]}

	case "network.operation.rollback":
		st := strArg(outMap, "state")
		if st == "restored" && outMap["verified"] == true {
			return true, OpStateRolledBack, map[string]any{"verified": true, "state": st, "parent_operation_id": op.ParentOperationID}
		}
		if st == "rolling_back" {
			return false, OpStateRunning, map[string]any{"verified": false, "state": st, "next_tool": "verify_operation"}
		}
		return false, OpStateUnknown, map[string]any{"verified": false, "state": st, "next_tool": "verify_operation"}

	case "network.tuning.apply":
		if outMap != nil && outMap["verified"] == true {
			return true, OpStateSucceeded, map[string]any{"verified": true, "state": outMap["state"], "effect": outMap["effect"]}
		}
		return false, OpStatePartial, map[string]any{"verified": false, "verify_detail": outMap["verify_detail"]}

	case "remote.deploy.node", "remote.gateway.set_dns", "remote.deploy.openwrt":
		if outMap != nil && outMap["success"] == true && outMap["verified"] == true {
			return true, OpStateSucceeded, map[string]any{"verified": true, "target": outMap["target"], "node_id": outMap["node_id"]}
		}
		return false, OpStateUnknown, map[string]any{"verified": false}

	case "cloud.node.create", "cloud.node.issue_claim_token":
		if outMap != nil && outMap["success"] == true && strings.TrimSpace(anyToString(outMap["node_id"])) != "" {
			return true, OpStateSucceeded, map[string]any{"verified": true, "node_id": anyToString(outMap["node_id"])}
		}
		return false, OpStateUnknown, map[string]any{"verified": false}

	case "help.kb.contribute":
		mdPath := strArg(outMap, "markdown_path")
		jsonPath := strArg(outMap, "json_path")
		if mdPath == "" || jsonPath == "" {
			return false, OpStateUnknown, map[string]any{"verified": false, "reason": "missing_output_path"}
		}
		if _, err := os.Stat(mdPath); err != nil {
			return false, OpStateUnknown, map[string]any{"verified": false, "error": err.Error()}
		}
		if _, err := os.Stat(jsonPath); err != nil {
			return false, OpStateUnknown, map[string]any{"verified": false, "error": err.Error()}
		}
		return true, OpStateSucceeded, map[string]any{"verified": true, "markdown_path": mdPath, "json_path": jsonPath}

	default:
		return false, OpStateUnknown, map[string]any{"verified": false}
	}
}

func isTrustedUserEventType(eventType string) bool {
	switch strings.ToLower(strings.TrimSpace(eventType)) {
	case "button_click", "explicit_confirm", "host_dialog_confirm", "shortcut_confirm", "touch_confirm":
		return true
	default:
		return false
	}
}

func isSafeUserEventID(id string) bool {
	id = strings.TrimSpace(id)
	if len(id) < 8 || len(id) > 128 {
		return false
	}
	for _, r := range id {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == ':' || r == '.') {
			return false
		}
	}
	return true
}

func (s *Server) registerAssistantOperationRoutes() {
	s.mux.HandleFunc("/api/v1/assistant/operations/preview", s.handleAssistantOperationPreview)
	s.mux.HandleFunc("/api/v1/assistant/operations/confirm", s.handleAssistantOperationConfirm)
	s.mux.HandleFunc("/api/v1/assistant/operations/execute", s.handleAssistantOperationExecute)
	s.mux.HandleFunc("/api/v1/assistant/operations/cancel", s.handleAssistantOperationCancel)
	s.mux.HandleFunc("/api/v1/assistant/operations/claim-upgrade", s.claimDesktopUpgrade)
	s.mux.HandleFunc("/api/v1/assistant/operations/status", getOnly(s.handleAssistantOperationStatus))
	s.mux.HandleFunc("/api/v1/assistant/operations/history", getOnly(s.handleAssistantOperationHistory))
}

func (s *Server) handleAssistantOperationPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "code": "method_not_allowed", "message": "POST only"})
		return
	}
	if ok, retry := s.rateLimiter().Allow("assistant:preview", mcpMutatePerMin, time.Minute); !ok {
		writeRateLimited(w, retry, "预览请求过于频繁，请稍后再试")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, mcpMaxBodyBytes)
	var req trustedPreviewRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Name) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "code": "invalid_request", "message": "name required"})
		return
	}
	if req.Arguments == nil {
		req.Arguments = map[string]any{}
	}
	if req.TargetDeviceID != "" {
		req.Arguments["target_device_id"] = req.TargetDeviceID
	}
	resolved, resolveErr := resolveMCPAction(req.Name, req.Arguments)
	if resolveErr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "code": resolveErr.Code, "message": resolveErr.Message})
		return
	}
	if !resolved.IsMutating {
		out, isErr := s.executeMCPReadContext(r.Context(), resolved.ToolName, resolved.Args)
		writeJSON(w, http.StatusOK, map[string]any{"success": !isErr, "read_only": true, "result": sanitizeOperationResult(out)})
		return
	}
	owner := r.Header.Get("Origin") + "|" + r.UserAgent()
	out, isErr := s.previewMCPOperation(resolved, mcpPreviewContext{
		owner:     owner,
		actorID:   req.ActorID,
		sessionID: req.SessionID,
		source:    "trusted_preview",
	})
	writeJSON(w, http.StatusOK, map[string]any{"success": !isErr, "preview": sanitizeOperationEvidence(out)})
}

func (s *Server) handleAssistantOperationConfirm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "code": "method_not_allowed", "message": "POST only"})
		return
	}
	if ok, retry := s.rateLimiter().Allow("assistant:confirm", 60, time.Minute); !ok {
		writeRateLimited(w, retry, "确认请求过于频繁，请稍后再试")
		return
	}
	if src := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Mynet-Client-Source"))); src == "mcp" || src == "model" || src == "llm" {
		writeJSON(w, http.StatusForbidden, map[string]any{"success": false, "code": "untrusted_client_source", "message": "外部 MCP 或模型通道不能签发可信确认"})
		return
	}
	authHash, authErr := s.verifyLocalAuth(r)
	if authErr != "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"success": false, "code": authErr, "message": "可信确认需要独立本机强鉴权"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, mcpMaxBodyBytes)
	var req trustedConfirmRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "code": "invalid_request", "message": "invalid json"})
		return
	}
	resp, status, code := s.confirmAssistantOperation(req, authHash)
	if code != "" {
		resp["success"] = false
		resp["code"] = code
		writeJSON(w, status, resp)
		return
	}
	resp["success"] = true
	writeJSON(w, status, resp)
}

func (s *Server) confirmAssistantOperation(req trustedConfirmRequest, authTokenHash string) (map[string]any, int, string) {
	now := s.now().UTC()
	if !req.UserConfirmed || !isSafeUserEventID(req.UserEventID) || !isTrustedUserEventType(req.UserEventType) {
		return map[string]any{"message": "可信确认必须包含有效的独立用户确认事件"}, http.StatusForbidden, "invalid_user_event"
	}
	if strings.TrimSpace(req.OperationID) == "" {
		return map[string]any{"message": "operation_id 必填"}, http.StatusBadRequest, "invalid_request"
	}

	mgr := s.opManager()
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	now = s.now().UTC()
	mgr.prune(now)

	if _, replayed := mgr.usedUserEvents[req.UserEventID]; replayed {
		return map[string]any{"message": "用户确认事件已使用，禁止重放"}, http.StatusForbidden, "user_event_replayed"
	}

	op := mgr.ops[strings.TrimSpace(req.OperationID)]
	if op == nil {
		return map[string]any{"message": "操作不存在或已过期"}, http.StatusNotFound, "operation_not_found"
	}
	if op.confirmedBy != "" || op.nonceConsumed {
		return map[string]any{"message": "该操作已确认，请勿重复提交"}, http.StatusConflict, "already_confirmed"
	}
	if op.State == OpStateExpired || !now.Before(op.ExpiresAt) {
		op.State = OpStateExpired
		op.Revision++
		op.UpdatedAt = now
		op.confirmationNonceHash = [32]byte{}
		return map[string]any{"operation_id": op.OperationID, "revision": op.Revision, "state": string(op.State), "message": "操作已过期，请重新预览"}, http.StatusGone, "operation_expired"
	}
	if op.State != OpStateAwaitingConfirmation {
		return map[string]any{"operation_id": op.OperationID, "revision": op.Revision, "state": string(op.State), "message": "当前操作状态不允许确认"}, http.StatusConflict, "invalid_operation_state"
	}

	if strings.TrimSpace(req.ActorID) == "" || req.ActorID != op.ActorID {
		return map[string]any{"operation_id": op.OperationID, "message": "确认主体与预览主体不匹配"}, http.StatusForbidden, "actor_mismatch"
	}
	if strings.TrimSpace(req.SessionID) == "" || req.SessionID != op.SessionID {
		return map[string]any{"operation_id": op.OperationID, "message": "确认会话与预览会话不匹配"}, http.StatusForbidden, "session_mismatch"
	}
	if strings.TrimSpace(req.TargetDeviceID) == "" || req.TargetDeviceID != op.TargetIdentity {
		return map[string]any{"operation_id": op.OperationID, "message": "确认目标设备与预览目标设备不匹配"}, http.StatusForbidden, "target_device_mismatch"
	}
	if strings.TrimSpace(req.NormalizedParamsDigest) == "" || req.NormalizedParamsDigest != op.NormalizedParamsDigest {
		return map[string]any{"operation_id": op.OperationID, "message": "参数摘要不匹配，拒绝确认"}, http.StatusConflict, "params_digest_mismatch"
	}
	if strings.TrimSpace(req.PreStateVersion) == "" || req.PreStateVersion != op.PreStateVersion {
		return map[string]any{"operation_id": op.OperationID, "message": "状态版本不匹配，拒绝确认"}, http.StatusConflict, "state_version_mismatch"
	}

	resolved, resolveErr := resolveMCPAction(op.ActionID, op.storedArgs)
	if resolveErr != nil {
		return map[string]any{"operation_id": op.OperationID, "message": resolveErr.Message}, http.StatusBadRequest, resolveErr.Code
	}

	// 确认前重新校验授权、目标设备与实时状态版本。
	if err := s.checkActionAuthorizationLocked(ActionAuthContext{
		ActorID:       op.ActorID,
		SessionID:     op.SessionID,
		TargetDevice:  op.TargetIdentity,
		ActionID:      op.ActionID,
		Permission:    resolved.Definition.RequiredPermission,
		Capability:    resolved.Definition.RequiredCapability,
		RiskLevel:     resolved.Definition.RiskLevel,
		Scope:         resolved.Definition.Scope,
		AuthTokenHash: authTokenHash,
	}, mgr); err != nil {
		op.State = OpStateCancelled
		op.FailureCode = "authorization_revoked"
		op.Revision++
		op.UpdatedAt = now
		return map[string]any{"operation_id": op.OperationID, "revision": op.Revision, "state": string(op.State), "message": "授权已撤销或不可用"}, http.StatusForbidden, "authorization_revoked"
	}

	curTarget := s.resolveTargetIdentity(resolved, op.storedArgs)
	if curTarget != op.TargetIdentity {
		op.State = OpStateCancelled
		op.FailureCode = "target_device_changed"
		op.Revision++
		op.UpdatedAt = now
		return map[string]any{"operation_id": op.OperationID, "revision": op.Revision, "state": string(op.State), "message": "目标设备身份已变化，请重新预览"}, http.StatusConflict, "target_device_changed"
	}

	curPreState, err := s.computePreStateVersion(resolved, op.storedArgs, op.TargetIdentity, op.owner)
	if err != nil || curPreState != op.PreStateVersion {
		op.State = OpStateCancelled
		op.FailureCode = "state_version_changed"
		op.Revision++
		op.UpdatedAt = now
		return map[string]any{"operation_id": op.OperationID, "revision": op.Revision, "state": string(op.State), "message": "目标状态已变化，请重新预览"}, http.StatusConflict, "state_version_changed"
	}

	var rawNonce [32]byte
	if _, err := rand.Read(rawNonce[:]); err != nil {
		return map[string]any{"message": "生成一次性确认凭据失败"}, http.StatusInternalServerError, "nonce_generation_failed"
	}
	nonceHex := hex.EncodeToString(rawNonce[:])
	op.confirmedBy = authTokenHash
	op.confirmationNonceHash = sha256.Sum256([]byte(nonceHex))

	ttl := defaultConfirmTTL
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
		if ttl > maxConfirmTTL {
			ttl = maxConfirmTTL
		}
	}
	confExp := now.Add(ttl)
	if confExp.After(op.ExpiresAt) {
		confExp = op.ExpiresAt
	}
	op.confirmationExpiresAt = confExp
	op.confirmedAt = now
	op.userEventID = req.UserEventID
	op.userEventType = req.UserEventType
	mgr.usedUserEvents[req.UserEventID] = op.OperationID
	op.Revision++
	op.UpdatedAt = now

	return map[string]any{
		"operation_id":             op.OperationID,
		"revision":                 op.Revision,
		"state":                    string(op.State),
		"confirmed":                true,
		"confirmation_nonce":       nonceHex,
		"expires_at":               op.confirmationExpiresAt.UTC().Format(time.RFC3339),
		"action_id":                op.ActionID,
		"target_identity":          op.TargetIdentity,
		"normalized_params_digest": op.NormalizedParamsDigest,
		"pre_state_version":        op.PreStateVersion,
	}, http.StatusOK, ""
}

func (s *Server) handleAssistantOperationExecute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "code": "method_not_allowed", "message": "POST only"})
		return
	}
	if ok, retry := s.rateLimiter().Allow("assistant:execute", 60, time.Minute); !ok {
		writeRateLimited(w, retry, "执行请求过于频繁，请稍后再试")
		return
	}
	if src := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Mynet-Client-Source"))); src == "mcp" || src == "model" || src == "llm" {
		writeJSON(w, http.StatusForbidden, map[string]any{"success": false, "code": "untrusted_client_source", "message": "外部 MCP 或模型通道不能直接执行写操作"})
		return
	}
	authHash, authErr := s.verifyLocalAuth(r)
	if authErr != "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"success": false, "code": authErr, "message": "执行前重新鉴权失败"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, mcpMaxBodyBytes)
	var req trustedExecuteRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "code": "invalid_request", "message": "invalid json"})
		return
	}
	resp, status, code := s.executeAssistantOperation(req, authHash)
	if code != "" {
		resp["success"] = false
		resp["code"] = code
		writeJSON(w, status, resp)
		return
	}
	writeJSON(w, status, resp)
}

func (s *Server) executeAssistantOperation(req trustedExecuteRequest, authTokenHash string) (map[string]any, int, string) {
	now := s.now().UTC()
	if strings.TrimSpace(req.OperationID) == "" {
		return map[string]any{"message": "operation_id 必填"}, http.StatusBadRequest, "invalid_request"
	}

	mgr := s.opManager()
	mgr.mu.Lock()
	mgr.prune(now)

	op := mgr.ops[strings.TrimSpace(req.OperationID)]
	if op == nil {
		defer mgr.mu.Unlock()
		return map[string]any{"message": "操作不存在或已过期"}, http.StatusNotFound, "operation_not_found"
	}

	if op.confirmedBy != "" && op.confirmedBy != authTokenHash {
		defer mgr.mu.Unlock()
		return map[string]any{"message": "授权已变更"}, http.StatusForbidden, "authorization_revoked"
	}
	if op.nonceConsumed {
		if op.ActorID != req.ActorID || op.SessionID != req.SessionID || op.TargetIdentity != req.TargetDeviceID || req.NormalizedParamsDigest != op.NormalizedParamsDigest {
			defer mgr.mu.Unlock()
			return map[string]any{"message": "重放请求与原操作不一致"}, http.StatusConflict, "idempotency_conflict"
		}
		resolved, err := resolveMCPAction(op.ActionID, op.storedArgs)
		if err != nil || s.checkActionAuthorizationLocked(ActionAuthContext{ActorID: op.ActorID, SessionID: op.SessionID, ActionID: op.ActionID, TargetDevice: op.TargetIdentity, Permission: resolved.Definition.RequiredPermission, Capability: resolved.Definition.RequiredCapability, RiskLevel: resolved.Definition.RiskLevel, Scope: resolved.Definition.Scope, AuthTokenHash: authTokenHash}, mgr) != nil {
			defer mgr.mu.Unlock()
			return map[string]any{"message": "授权已撤销"}, http.StatusForbidden, "authorization_revoked"
		}
	}
	// 幂等重放检查：同一幂等键或已完成消费的操作直接返回已记录结果，绝不重复执行写入。
	idemKey := strings.TrimSpace(req.IdempotencyKey)
	if idemKey == "" {
		idemKey = op.OperationID
	}
	if existingID, exists := mgr.idempotency[req.ActorID+"|"+idemKey]; exists {
		existing := mgr.ops[existingID]
		if existing != nil {
			if existing.OperationID != op.OperationID ||
				existing.ActorID != req.ActorID ||
				existing.SessionID != req.SessionID ||
				existing.TargetIdentity != req.TargetDeviceID ||
				(req.NormalizedParamsDigest != "" && existing.NormalizedParamsDigest != req.NormalizedParamsDigest) {
				defer mgr.mu.Unlock()
				return map[string]any{"operation_id": op.OperationID, "message": "幂等键与已有操作参数或目标冲突"}, http.StatusConflict, "idempotency_conflict"
			}
			if existing.State == OpStateRunning || existing.State == OpStateVerifying {
				defer mgr.mu.Unlock()
				return map[string]any{
					"operation_id": existing.OperationID,
					"revision":     existing.Revision,
					"state":        string(existing.State),
					"message":      "操作正在执行或验证中，请勿重复提交",
				}, http.StatusConflict, "operation_in_progress"
			}
			if existing.resultRecorded {
				replay := buildExecuteResponse(existing, true)
				defer mgr.mu.Unlock()
				return replay, http.StatusOK, ""
			}
		}
	}

	if op.nonceConsumed {
		if op.resultRecorded && op.ActorID == req.ActorID && op.SessionID == req.SessionID && op.TargetIdentity == req.TargetDeviceID {
			replay := buildExecuteResponse(op, true)
			defer mgr.mu.Unlock()
			return replay, http.StatusOK, ""
		}
		defer mgr.mu.Unlock()
		return map[string]any{"operation_id": op.OperationID, "revision": op.Revision, "state": string(op.State), "message": "确认凭据已被消费，禁止重复执行"}, http.StatusConflict, "confirmation_already_consumed"
	}

	if op.State == OpStateExpired || !now.Before(op.ExpiresAt) || (!op.confirmationExpiresAt.IsZero() && !now.Before(op.confirmationExpiresAt)) {
		op.State = OpStateExpired
		op.Revision++
		op.UpdatedAt = now
		op.confirmationNonceHash = [32]byte{}
		defer mgr.mu.Unlock()
		return map[string]any{"operation_id": op.OperationID, "revision": op.Revision, "state": string(op.State), "message": "确认已过期，请重新预览并确认"}, http.StatusGone, "operation_expired"
	}

	if op.State != OpStateAwaitingConfirmation {
		defer mgr.mu.Unlock()
		return map[string]any{"operation_id": op.OperationID, "revision": op.Revision, "state": string(op.State), "message": "操作尚未完成可信确认或状态不允许执行"}, http.StatusConflict, "invalid_operation_state"
	}

	if strings.TrimSpace(req.ConfirmationNonce) == "" {
		defer mgr.mu.Unlock()
		return map[string]any{"operation_id": op.OperationID, "message": "缺少一次性确认凭据"}, http.StatusForbidden, "confirmation_nonce_required"
	}
	gotNonceHash := sha256.Sum256([]byte(req.ConfirmationNonce))
	if op.confirmationNonceHash == ([32]byte{}) || subtle.ConstantTimeCompare(gotNonceHash[:], op.confirmationNonceHash[:]) != 1 {
		defer mgr.mu.Unlock()
		return map[string]any{"operation_id": op.OperationID, "message": "确认凭据无效或已失效"}, http.StatusForbidden, "invalid_confirmation_nonce"
	}

	if strings.TrimSpace(req.ActorID) == "" || req.ActorID != op.ActorID {
		defer mgr.mu.Unlock()
		return map[string]any{"operation_id": op.OperationID, "message": "执行主体与确认主体不匹配"}, http.StatusForbidden, "actor_mismatch"
	}
	if strings.TrimSpace(req.SessionID) == "" || req.SessionID != op.SessionID {
		defer mgr.mu.Unlock()
		return map[string]any{"operation_id": op.OperationID, "message": "执行会话与确认会话不匹配"}, http.StatusForbidden, "session_mismatch"
	}
	if strings.TrimSpace(req.TargetDeviceID) == "" || req.TargetDeviceID != op.TargetIdentity {
		defer mgr.mu.Unlock()
		return map[string]any{"operation_id": op.OperationID, "message": "执行目标设备与确认目标设备不匹配"}, http.StatusForbidden, "target_device_mismatch"
	}
	if req.NormalizedParamsDigest != op.NormalizedParamsDigest {
		defer mgr.mu.Unlock()
		return map[string]any{"operation_id": op.OperationID, "message": "参数摘要与确认摘要不匹配"}, http.StatusConflict, "params_digest_mismatch"
	}

	resolved, resolveErr := resolveMCPAction(op.ActionID, op.storedArgs)
	if resolveErr != nil {
		defer mgr.mu.Unlock()
		return map[string]any{"operation_id": op.OperationID, "message": resolveErr.Message}, http.StatusBadRequest, resolveErr.Code
	}
	if len(req.Arguments) > 0 {
		// 若执行请求附带参数，必须与已确认参数摘要完全一致，防止参数篡改。
		checkArgs := cloneAnyMap(req.Arguments)
		if op.TaskRef != "" && checkArgs["operation_id"] == nil && (op.ActionID == "remote.upgrade.run" || op.ActionID == "network.operation.rollback" || op.ActionID == "network.tuning.apply") {
			checkArgs["operation_id"] = op.TaskRef
		}
		chkResolved, chkErr := resolveMCPAction(op.ActionID, checkArgs)
		if chkErr != nil {
			defer mgr.mu.Unlock()
			return map[string]any{"operation_id": op.OperationID, "message": chkErr.Message}, http.StatusBadRequest, chkErr.Code
		}
		chkDigest, _ := computeNormalizedParamsDigest(chkResolved, checkArgs)
		if chkDigest != op.NormalizedParamsDigest {
			defer mgr.mu.Unlock()
			return map[string]any{"operation_id": op.OperationID, "message": "执行参数与已确认参数摘要不一致"}, http.StatusConflict, "params_digest_mismatch"
		}
	}

	// 执行前重新鉴权。
	if err := s.checkActionAuthorizationLocked(ActionAuthContext{
		ActorID:       op.ActorID,
		SessionID:     op.SessionID,
		TargetDevice:  op.TargetIdentity,
		ActionID:      op.ActionID,
		Permission:    resolved.Definition.RequiredPermission,
		Capability:    resolved.Definition.RequiredCapability,
		RiskLevel:     resolved.Definition.RiskLevel,
		Scope:         resolved.Definition.Scope,
		AuthTokenHash: authTokenHash,
	}, mgr); err != nil {
		op.State = OpStateCancelled
		op.FailureCode = "authorization_revoked"
		op.Revision++
		op.UpdatedAt = now
		op.confirmationNonceHash = [32]byte{}
		defer mgr.mu.Unlock()
		return map[string]any{"operation_id": op.OperationID, "revision": op.Revision, "state": string(op.State), "message": "执行前重新鉴权失败，授权已撤销"}, http.StatusForbidden, "authorization_revoked"
	}

	// 执行前重新核对目标设备身份。
	curTarget := s.resolveTargetIdentity(resolved, op.storedArgs)
	if curTarget != op.TargetIdentity {
		op.State = OpStateCancelled
		op.FailureCode = "target_device_changed"
		op.Revision++
		op.UpdatedAt = now
		op.confirmationNonceHash = [32]byte{}
		defer mgr.mu.Unlock()
		return map[string]any{"operation_id": op.OperationID, "revision": op.Revision, "state": string(op.State), "message": "目标设备身份已变化，已阻止写入"}, http.StatusConflict, "target_device_changed"
	}

	// 执行前重新核对实时状态版本（状态变化零写）。
	curPreState, err := s.computePreStateVersion(resolved, op.storedArgs, op.TargetIdentity, op.owner)
	if err != nil || curPreState != op.PreStateVersion {
		op.State = OpStateCancelled
		op.FailureCode = "state_version_changed"
		op.Revision++
		op.UpdatedAt = now
		op.confirmationNonceHash = [32]byte{}
		defer mgr.mu.Unlock()
		return map[string]any{"operation_id": op.OperationID, "revision": op.Revision, "state": string(op.State), "message": "目标状态已变化，已阻止写入，请重新预览"}, http.StatusConflict, "state_version_changed"
	}

	now = s.now().UTC()
	if !now.Before(op.confirmationExpiresAt) {
		defer mgr.mu.Unlock()
		op.State = OpStateExpired
		op.Revision++
		op.confirmationNonceHash = [32]byte{}
		return map[string]any{"message": "确认已过期"}, http.StatusGone, "operation_expired"
	}
	// 原子消费一次性确认凭据并进入 running 态。
	op.nonceConsumed = true
	op.consumedAt = now
	op.confirmationNonceHash = [32]byte{}
	op.IdempotencyKey = idemKey
	op.State = OpStateRunning
	op.Revision++
	op.UpdatedAt = now
	mgr.idempotency[op.ActorID+"|"+idemKey] = op.OperationID
	mgr.mu.Unlock()

	// 执行受控写入（唯一生产写路径）。
	writeArgs := cloneAnyMap(op.storedArgs)
	if resolved.ActionID == "remote.deploy.node" || resolved.ActionID == "remote.deploy.openwrt" {
		writeArgs["_installer_digest"] = op.installerDigest
	}
	execOut, execErr := s.executeAuthorizedMCPWriteTool(resolved, writeArgs)

	// 进入 verifying 态并执行回读验证。
	verifyStart := s.now().UTC()
	mgr.mu.Lock()
	op.State = OpStateVerifying
	op.Revision++
	op.UpdatedAt = verifyStart
	mgr.mu.Unlock()

	verified, finalState, verifyEvidence := s.verifyOperationReadback(op, execOut, execErr)

	doneAt := s.now().UTC()
	sanitizedResult := sanitizeOperationResult(execOut)
	evidence := cloneAnyMap(op.RedactedEvidence)
	if evidence == nil {
		evidence = map[string]any{}
	}
	evidence["execution"] = sanitizeOperationEvidence(execOut)
	evidence["verification"] = sanitizeOperationEvidence(verifyEvidence)
	evidence["verified"] = verified
	evidence["final_state"] = string(finalState)

	mgr.mu.Lock()
	op.State = finalState
	op.Verified = verified
	if op.ActionID == "remote.upgrade.run" {
		if result, ok := execOut.(netArgs); ok {
			op.FailureCode = strArg(result, "code")
		}
	}
	op.result = sanitizedResult
	op.resultIsError = execErr
	op.resultRecorded = true
	op.RedactedEvidence = evidence
	op.Revision++
	op.UpdatedAt = doneAt
	mgr.recordHistoryLocked(op)
	resp := buildExecuteResponse(op, false)
	mgr.mu.Unlock()

	return resp, http.StatusOK, ""
}

func buildExecuteResponse(op *AssistantOperation, idempotentReplay bool) map[string]any {
	return map[string]any{
		"success":             !op.resultIsError,
		"operation_id":        op.OperationID,
		"revision":            op.Revision,
		"state":               string(op.State),
		"verified":            op.Verified,
		"idempotent_replay":   idempotentReplay,
		"action_id":           op.ActionID,
		"target_identity":     op.TargetIdentity,
		"task_ref":            op.TaskRef,
		"parent_operation_id": op.ParentOperationID,
		"result":              op.result,
		"redacted_evidence":   op.RedactedEvidence,
		"recovery_spec":       op.RecoverySpec,
	}
}

func (s *Server) handleAssistantOperationCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "code": "method_not_allowed", "message": "POST only"})
		return
	}
	authHash, authErr := s.verifyLocalAuth(r)
	if authErr != "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"success": false, "code": authErr, "message": "取消操作需要本机强鉴权"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, mcpMaxBodyBytes)
	var req trustedCancelRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.OperationID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "code": "invalid_request", "message": "operation_id required"})
		return
	}
	resp, status, code := s.cancelAssistantOperation(req, authHash)
	if code != "" {
		resp["success"] = false
		resp["code"] = code
		writeJSON(w, status, resp)
		return
	}
	resp["success"] = true
	writeJSON(w, status, resp)
}

func (s *Server) cancelAssistantOperation(req trustedCancelRequest, authTokenHash string) (map[string]any, int, string) {
	now := s.now().UTC()
	mgr := s.opManager()
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	mgr.prune(now)

	op := mgr.ops[strings.TrimSpace(req.OperationID)]
	if op == nil {
		return map[string]any{"message": "操作不存在"}, http.StatusNotFound, "operation_not_found"
	}
	if req.ActorID != op.ActorID || req.SessionID != op.SessionID {
		return map[string]any{"operation_id": op.OperationID, "message": "主体或会话不匹配"}, http.StatusForbidden, "actor_mismatch"
	}
	if err := s.checkActionAuthorizationLocked(ActionAuthContext{
		ActorID:       op.ActorID,
		SessionID:     op.SessionID,
		TargetDevice:  op.TargetIdentity,
		ActionID:      op.ActionID,
		Permission:    "mynet.local.write",
		AuthTokenHash: authTokenHash,
	}, mgr); err != nil {
		return map[string]any{"operation_id": op.OperationID, "message": "授权校验失败"}, http.StatusForbidden, "authorization_revoked"
	}
	if op.State != OpStateAwaitingConfirmation && op.State != OpStateNeedsInput && op.State != OpStateDraft && op.State != OpStatePreflight {
		return map[string]any{"operation_id": op.OperationID, "revision": op.Revision, "state": string(op.State), "message": "当前状态不可取消"}, http.StatusConflict, "invalid_operation_state"
	}
	op.State = OpStateCancelled
	op.Revision++
	op.UpdatedAt = now
	op.confirmationNonceHash = [32]byte{}
	return map[string]any{
		"operation_id": op.OperationID,
		"revision":     op.Revision,
		"state":        string(op.State),
	}, http.StatusOK, ""
}

func (s *Server) handleAssistantOperationStatus(w http.ResponseWriter, r *http.Request) {
	authHash, authErr := s.verifyLocalAuth(r)
	if authErr != "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"success": false, "code": authErr, "message": "查询操作状态需要本机强鉴权"})
		return
	}
	opID := strings.TrimSpace(r.URL.Query().Get("operation_id"))
	resp, status, code := s.getAssistantOperation(opID, authHash)
	if code != "" {
		resp["success"] = false
		resp["code"] = code
		writeJSON(w, status, resp)
		return
	}
	resp["success"] = true
	writeJSON(w, status, resp)
}

func (s *Server) getAssistantOperation(operationID, authTokenHash string) (map[string]any, int, string) {
	now := s.now().UTC()
	mgr := s.opManager()
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	mgr.prune(now)

	op := mgr.ops[strings.TrimSpace(operationID)]
	if op == nil {
		return map[string]any{"message": "操作不存在"}, http.StatusNotFound, "operation_not_found"
	}
	if err := s.checkActionAuthorizationLocked(ActionAuthContext{
		ActorID:       op.ActorID,
		SessionID:     op.SessionID,
		TargetDevice:  op.TargetIdentity,
		ActionID:      op.ActionID,
		Permission:    "mynet.local.read",
		AuthTokenHash: authTokenHash,
	}, mgr); err != nil {
		return map[string]any{"message": "授权校验失败"}, http.StatusForbidden, "authorization_revoked"
	}
	// 状态查询绝不返回 confirmation_nonce 或敏感凭据。
	return map[string]any{
		"operation_id":             op.OperationID,
		"revision":                 op.Revision,
		"state":                    string(op.State),
		"actor_id":                 op.ActorID,
		"session_id":               op.SessionID,
		"target_identity":          op.TargetIdentity,
		"action_id":                op.ActionID,
		"action_version":           op.ActionVersion,
		"normalized_params_digest": op.NormalizedParamsDigest,
		"pre_state_version":        op.PreStateVersion,
		"plan_id":                  op.PlanID,
		"task_ref":                 op.TaskRef,
		"parent_operation_id":      op.ParentOperationID,
		"expires_at":               op.ExpiresAt.UTC().Format(time.RFC3339),
		"verified":                 op.Verified,
		"failure_code":             op.FailureCode,
		"redacted_evidence":        op.RedactedEvidence,
		"recovery_spec":            op.RecoverySpec,
	}, http.StatusOK, ""
}

// Use the same read-only probe and projection at preview, confirmation and consumption.
func (s *Server) remoteAssistantProbe(r ActionResolution, args netArgs) (netArgs, error) {
	a := cloneAnyMap(args)
	a["confirm"] = false
	var out any
	var bad bool
	switch r.ActionID {
	case "remote.deploy.node":
		out, bad = s.mcpRemoteDeployNode(a)
	case "remote.gateway.set_dns":
		out, bad = s.mcpRemoteSetGatewayDNS(a)
	case "remote.deploy.openwrt":
		out, bad = s.mcpRemoteDeployOpenWrt(a)
	}
	m, ok := out.(netArgs)
	if bad || !ok {
		return nil, errors.New("远端只读预检失败")
	}
	return m, nil
}
func remoteAssistantVersion(target string, m netArgs) string {
	snapshot := netArgs{"target": target}
	for _, key := range []string{"preflight", "node_id", "node_name", "gateway_ip", "dns_ip", "channel", "pkg_mgr", "installer_sha256"} {
		snapshot[key] = m[key]
	}
	return hashCanonicalJSON(snapshot)
}
