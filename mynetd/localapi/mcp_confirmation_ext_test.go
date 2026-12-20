package localapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

func newTestAssistantServer(t *testing.T) (*Server, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	s := NewServer(Config{Token: "0123456789abcdef0123456789abcdef"})
	tok := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	s.SetAssistantToken(tok)
	s.DeviceFingerprint = func() string { return "test-fp-local-01" }
	state := &domain.ProxyIntentState{}
	s.ProxyLoad = func(string) (*domain.ProxyIntentState, error) { return state, nil }
	s.ProxySave = func(_ string, st *domain.ProxyIntentState) error { state = st; return nil }
	return s, tok
}

func TestAssistantWebUISessionGrantAndLifecycle(t *testing.T) {
	s, assistantTok := newTestAssistantServer(t)
	localHost := "127.0.0.1:8096"
	sameOrigin := "http://" + localHost
	otherOrigin := "http://" + "cross-origin.invalid"

	// 1. Non-loopback or MCP source must be rejected for session-grant
	reqBadIP := httptest.NewRequest(http.MethodGet, "/api/v1/assistant/operations/session-grant", nil)
	reqBadIP.Host = localHost
	reqBadIP.RemoteAddr = "192.0.2.5:12345"
	reqBadIP.AddCookie(&http.Cookie{Name: AuthCookieName, Value: s.Token()})
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, reqBadIP)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback, got %d: %s", rec.Code, rec.Body.String())
	}

	reqMCP := httptest.NewRequest(http.MethodGet, "/api/v1/assistant/operations/session-grant", nil)
	reqMCP.Host = localHost
	reqMCP.RemoteAddr = "127.0.0.1:54321"
	reqMCP.Header.Set("X-Mynet-Client-Source", "mcp")
	reqMCP.AddCookie(&http.Cookie{Name: AuthCookieName, Value: s.Token()})
	rec = httptest.NewRecorder()
	s.mux.ServeHTTP(rec, reqMCP)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for mcp source, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Valid loopback browser with HttpOnly cookie gets short-lived grant (never raw assistantToken)
	reqOK := httptest.NewRequest(http.MethodGet, "/api/v1/assistant/operations/session-grant", nil)
	reqOK.RemoteAddr = "127.0.0.1:54321"
	reqOK.Host = localHost
	reqOK.Header.Set("Origin", sameOrigin)
	reqOK.AddCookie(&http.Cookie{Name: AuthCookieName, Value: s.Token()})
	rec = httptest.NewRecorder()
	s.mux.ServeHTTP(rec, reqOK)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid loopback browser, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), assistantTok) {
		t.Fatalf("session-grant leaked raw assistantToken")
	}
	var grantResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &grantResp); err != nil {
		t.Fatalf("decode grant resp: %v", err)
	}
	grant, _ := grantResp["grant"].(string)
	if grant == "" {
		t.Fatalf("expected non-empty grant, got %v", grantResp)
	}

	// 3. Preview + Confirm + Execute batch DNS domains via WebUI grant
	previewBody, _ := json.Marshal(map[string]any{
		"name":       "local.accel.domains.manage",
		"actor_id":   "webui-user",
		"session_id": "sess-1",
		"arguments": map[string]any{
			"action":  "add",
			"domains": []string{"OpenAI.com.", "github.com", "openai.com", "not a domain", "127.0.0.1"},
		},
	})
	reqPrev := httptest.NewRequest(http.MethodPost, "/api/v1/assistant/operations/preview", bytes.NewReader(previewBody))
	reqPrev.RemoteAddr = "127.0.0.1:54321"
	reqPrev.Host = localHost
	recPrev := httptest.NewRecorder()
	s.mux.ServeHTTP(recPrev, reqPrev)
	if recPrev.Code != http.StatusOK {
		t.Fatalf("preview failed: %d %s", recPrev.Code, recPrev.Body.String())
	}
	var prevEnv struct {
		Success bool           `json:"success"`
		Preview map[string]any `json:"preview"`
	}
	if err := json.Unmarshal(recPrev.Body.Bytes(), &prevEnv); err != nil || !prevEnv.Success {
		t.Fatalf("invalid preview resp: %s", recPrev.Body.String())
	}
	added := toStringSlice(prevEnv.Preview["added_domains"])
	invalid := toStringSlice(prevEnv.Preview["invalid_domains"])
	ignored := toStringSlice(prevEnv.Preview["ignored_domains"])
	if len(added) != 2 || len(invalid) != 2 || len(ignored) != 1 {
		t.Fatalf("unexpected diff preview: added=%v invalid=%v ignored=%v", added, invalid, ignored)
	}

	// Cross-origin confirm with valid grant must fail
	confirmPayload, _ := json.Marshal(map[string]any{
		"operation_id":             prevEnv.Preview["operation_id"],
		"actor_id":                 "webui-user",
		"session_id":               "sess-1",
		"target_device_id":         prevEnv.Preview["target_identity"],
		"normalized_params_digest": prevEnv.Preview["normalized_params_digest"],
		"pre_state_version":        prevEnv.Preview["pre_state_version"],
		"user_event_id":            "evt-webui-confirm-001",
		"user_event_type":          "button_click",
		"user_confirmed":           true,
	})
	reqCross := httptest.NewRequest(http.MethodPost, "/api/v1/assistant/operations/confirm", bytes.NewReader(confirmPayload))
	reqCross.RemoteAddr = "127.0.0.1:54321"
	reqCross.Host = localHost
	reqCross.Header.Set("Origin", otherOrigin)
	reqCross.Header.Set(assistantGrantHeader, grant)
	reqCross.AddCookie(&http.Cookie{Name: AuthCookieName, Value: s.Token()})
	recCross := httptest.NewRecorder()
	s.mux.ServeHTTP(recCross, reqCross)
	if recCross.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for cross-origin grant, got %d", recCross.Code)
	}

	// Same-origin confirm with valid grant succeeds
	reqConf := httptest.NewRequest(http.MethodPost, "/api/v1/assistant/operations/confirm", bytes.NewReader(confirmPayload))
	reqConf.RemoteAddr = "127.0.0.1:54321"
	reqConf.Host = localHost
	reqConf.Header.Set("Origin", sameOrigin)
	reqConf.Header.Set(assistantGrantHeader, grant)
	reqConf.AddCookie(&http.Cookie{Name: AuthCookieName, Value: s.Token()})
	recConf := httptest.NewRecorder()
	s.mux.ServeHTTP(recConf, reqConf)
	if recConf.Code != http.StatusOK {
		t.Fatalf("confirm failed: %d %s", recConf.Code, recConf.Body.String())
	}
	var confResp map[string]any
	_ = json.Unmarshal(recConf.Body.Bytes(), &confResp)
	nonce, _ := confResp["confirmation_nonce"].(string)
	if nonce == "" {
		t.Fatalf("expected confirmation_nonce, got %v", confResp)
	}

	// Execute with valid grant + nonce
	execPayload, _ := json.Marshal(map[string]any{
		"operation_id":             prevEnv.Preview["operation_id"],
		"confirmation_nonce":       nonce,
		"actor_id":                 "webui-user",
		"session_id":               "sess-1",
		"target_device_id":         prevEnv.Preview["target_identity"],
		"normalized_params_digest": prevEnv.Preview["normalized_params_digest"],
		"idempotency_key":          "idem-batch-001",
	})
	reqExec := httptest.NewRequest(http.MethodPost, "/api/v1/assistant/operations/execute", bytes.NewReader(execPayload))
	reqExec.RemoteAddr = "127.0.0.1:54321"
	reqExec.Host = localHost
	reqExec.Header.Set("Origin", sameOrigin)
	reqExec.Header.Set(assistantGrantHeader, grant)
	reqExec.AddCookie(&http.Cookie{Name: AuthCookieName, Value: s.Token()})
	recExec := httptest.NewRecorder()
	s.mux.ServeHTTP(recExec, reqExec)
	if recExec.Code != http.StatusOK {
		t.Fatalf("execute failed: %d %s", recExec.Code, recExec.Body.String())
	}
	var execResp map[string]any
	_ = json.Unmarshal(recExec.Body.Bytes(), &execResp)
	if execResp["state"] != string(OpStateSucceeded) || execResp["verified"] != true {
		t.Fatalf("expected succeeded+verified, got %v", execResp)
	}

	// 4. Operation history recorded & persisted to disk
	histPath := filepath.Join(os.Getenv("MYNET_HOME"), "var", "assistant-history.json")
	if _, err := os.Stat(histPath); err != nil {
		t.Fatalf("expected history file at %s: %v", histPath, err)
	}
	reqHist := httptest.NewRequest(http.MethodGet, "/api/v1/assistant/operations/history", nil)
	reqHist.RemoteAddr = "127.0.0.1:54321"
	reqHist.Host = localHost
	reqHist.AddCookie(&http.Cookie{Name: AuthCookieName, Value: s.Token()})
	recHist := httptest.NewRecorder()
	s.mux.ServeHTTP(recHist, reqHist)
	if recHist.Code != http.StatusOK {
		t.Fatalf("history query failed: %d %s", recHist.Code, recHist.Body.String())
	}
	var histResp struct {
		Success bool                    `json:"success"`
		Items   []OperationHistoryEntry `json:"items"`
	}
	if err := json.Unmarshal(recHist.Body.Bytes(), &histResp); err != nil || !histResp.Success || len(histResp.Items) == 0 {
		t.Fatalf("unexpected history response: %s", recHist.Body.String())
	}
	if !histResp.Items[0].Recoverable || histResp.Items[0].RollbackActionID != "local.accel.domains.manage" {
		t.Fatalf("expected recoverable rollback spec in history, got %+v", histResp.Items[0])
	}

	// 5. Rotating assistant token immediately invalidates old grant
	s.RotateAssistantToken()
	if validAssistantBrowserGrant(s.assistantToken, s.Token(), grant, time.Now()) {
		t.Fatalf("expected old grant to be invalid after token rotation")
	}
}
