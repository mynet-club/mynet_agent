package localapi

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/utc/provision"
)

// UTCActionClient is only used by the explicit local action handler. Background
// notifications cannot change switches or pair approvals.
func (s *Server) UTCActionClient(ctx context.Context, node, tenant string, active func() bool) (provision.Client, error) {
	first, _ := s.mcpRequireCredential()
	if first == nil || first.UserID == "" || tenant == "" || first.TenantID != tenant || !active() {
		return provision.Client{}, provision.ErrAccount
	}
	current := func() bool {
		c, _ := s.mcpRequireCredential()
		return ctx.Err() == nil && active() && c != nil && c.UserID == first.UserID && c.TenantID == tenant
	}
	return provision.Client{Node: node, Context: ctx, Current: current, Call: func(method, path string, body any) ([]byte, int, error) {
		c, _ := s.mcpRequireCredential()
		if c == nil || c.UserID != first.UserID || c.TenantID != tenant || !current() || !actionPath(method, path, node) {
			return nil, 403, provision.ErrAccount
		}
		return s.mcpCloudCall(ctx, c, method, path, body)
	}}, nil
}

func actionPath(method, path, node string) bool {
	const base = "/api/v1/utc/"
	switch method {
	case http.MethodGet:
		return path == base+"client-config?node_id="+node || path == base+"pair-requests"
	case http.MethodPut:
		return path == base+"acceleration/"+node
	case http.MethodPost:
		if path == base+"client-enroll" || path == base+"pair-requests" {
			return true
		}
		id, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(path, base+"pair-requests/"), "/revoke"), 10, 64)
		return err == nil && id != 0 && path == base+"pair-requests/"+strconv.FormatUint(id, 10)+"/revoke"
	}
	return false
}

func (s *Server) handleUTCActions(w http.ResponseWriter, r *http.Request) {
	fail := func(code int, reason, msg string) {
		writeJSON(w, code, map[string]any{"success": false, "reason_code": reason, "message": msg})
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		fail(405, "METHOD_NOT_ALLOWED", "仅支持 POST")
		return
	}
	// ensureToken bootstraps the browser session but does not authenticate
	// a mutation. Require the cookie already present on the incoming request.
	if origin := r.Header.Get("Origin"); origin != "" && !strings.EqualFold(origin, "http://"+r.Host) {
		fail(http.StatusForbidden, "UTC_ORIGIN_INVALID", "请从本机管理页面操作")
		return
	}
	s.mu.Lock()
	token := s.tok
	s.mu.Unlock()
	cookie, err := r.Cookie(AuthCookieName)
	if err != nil || token == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(token)) != 1 {
		fail(http.StatusUnauthorized, "UTC_LOCAL_AUTH_REQUIRED", "请刷新本机管理页面后重试")
		return
	}
	var a provision.Action
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if dec.Decode(&a) != nil || dec.Decode(new(any)) != io.EOF || !a.Valid() {
		fail(400, "INVALID_UTC_ACTION", "请检查节点、对端与操作类型")
		return
	}
	if s.UTCAction == nil {
		fail(503, "UTC_UNAVAILABLE", "本机 Agent 未提供 UTC 操作")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 75*time.Second)
	defer cancel()
	var out provision.Outcome
	if !s.TryRunExclusive(func() error { out, err = s.UTCAction(ctx, a); return err }) {
		fail(409, "UTC_BUSY", "配置正在变更，请稍后再试")
		return
	}
	if err != nil {
		if errors.Is(err, provision.ErrAccount) || errors.Is(err, context.Canceled) {
			fail(409, "UTC_SESSION_CHANGED", "请确认已登录并重新选择当前在线节点")
			return
		}
		if out.Cloud == "paired" || out.Cloud == "revoked" {
			fail(409, "UTC_PROJECTION_PENDING", "云端已受理，本地同步未完成，请刷新状态并重新同步配置")
			return
		}
		fail(409, "UTC_ACTION_FAILED", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"success": true, "data": out})
}
