package localapi

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newTestServer(t *testing.T) *Server {
	t.Helper()
	s := NewServer(Config{Listen: "127.0.0.1:0", AllowedHosts: nil})
	// G3：凭证/指纹经注入（组合根在 cmd/mynetd）；测试给假实现
	s.SaveLoginSession = func(sess LoginSession) error { return nil }
	s.DeviceFingerprint = func() string { return "test-fp" }
	return s
}

func TestD1_CookieIsHttpOnlyAndSameSiteStrict(t *testing.T) {
	s := newTestServer(t)
	h := s.withSecurity(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	req := httptest.NewRequest("GET", "http://127.0.0.1:8096/", nil)
	req.Host = "127.0.0.1:8096"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	var found *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == AuthCookieName {
			found = c
		}
	}
	if found == nil {
		t.Fatal("token cookie not set")
	}
	if !found.HttpOnly {
		t.Fatal("cookie must be HttpOnly")
	}
	if found.SameSite != http.SameSiteStrictMode {
		t.Fatalf("SameSite=%v want Strict", found.SameSite)
	}
	if found.Value == "" {
		t.Fatal("empty token")
	}
}

func TestD2_RejectsForeignHostAndOrigin(t *testing.T) {
	s := newTestServer(t)
	h := s.withSecurity(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))

	// DNS rebinding：Host 指向攻击者域名
	req := httptest.NewRequest("GET", "http://evil.example/", nil)
	req.Host = "evil.example"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("evil host got %d", rec.Code)
	}

	// 恶意网页 Origin
	req = httptest.NewRequest("GET", "http://127.0.0.1:8096/", nil)
	req.Host = "127.0.0.1:8096"
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("evil origin got %d", rec.Code)
	}

	// 同源回环 Origin 放行
	req = httptest.NewRequest("GET", "http://127.0.0.1:8096/", nil)
	req.Host = "127.0.0.1:8096"
	req.Header.Set("Origin", "http://127.0.0.1:8096")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("loopback origin got %d", rec.Code)
	}
}

func TestDefaultListenIs8096(t *testing.T) {
	if DefaultListen != "127.0.0.1:8096" {
		t.Fatalf("DefaultListen=%s", DefaultListen)
	}
}

func TestCommandWhitelist(t *testing.T) {
	if !allowedSubcommand("detector") || !allowedSubcommand("metrics") {
		t.Fatal("detector/metrics must be allowed")
	}
	if allowedSubcommand("/bin/sh") || allowedSubcommand("curl") {
		t.Fatal("arbitrary commands must be denied")
	}
}

func TestStatusEndpoint(t *testing.T) {
	s := newTestServer(t)
	req := httptest.NewRequest("GET", "/api/v1/status", nil)
	req.Host = "127.0.0.1:8096"
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	body, _ := io.ReadAll(rec.Body)
	if !strings.Contains(string(body), "transport-only") || !strings.Contains(string(body), `"release_build"`) {
		t.Fatalf("body=%s", body)
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
}

func TestD10_NodesSwitchRequiresNodeID(t *testing.T) {
	s := newTestServer(t)
	req := httptest.NewRequest("POST", "/api/v1/nodes/switch", strings.NewReader(`{}`))
	req.Host = "127.0.0.1:8096"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("got %d", rec.Code)
	}
}

func TestE4_CommandResultFromLua(t *testing.T) {
	s := newTestServer(t)
	got := ""
	s.OnResult = func(id string, ok bool, message, source string) {
		got = id + "/" + source
	}
	req := httptest.NewRequest("POST", "/api/v1/command-result",
		strings.NewReader(`{"id":"c9","ok":true,"message":"done","source":"lua"}`))
	req.Host = "127.0.0.1:8096"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)
	if rec.Code != 200 || got != "c9/lua" {
		t.Fatalf("code=%d got=%q", rec.Code, got)
	}
}

func TestRemoteMonitorPolicyEndpoints(t *testing.T) {
	s := newTestServer(t)
	enabled := true
	s.RemoteMonitorGet = func() bool { return enabled }
	s.RemoteMonitorSet = func(v bool) error {
		enabled = v
		return nil
	}

	// GET returns current state
	req := httptest.NewRequest("GET", "/api/v1/policy/remote-monitor", nil)
	req.Host = "127.0.0.1:8096"
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"enabled":true`) {
		t.Fatalf("GET code=%d body=%s", rec.Code, rec.Body.String())
	}

	// POST toggles state to false
	req = httptest.NewRequest("POST", "/api/v1/policy/remote-monitor", strings.NewReader(`{"enabled":false}`))
	req.Host = "127.0.0.1:8096"
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)
	if rec.Code != 200 || enabled != false || !strings.Contains(rec.Body.String(), `"enabled":false`) {
		t.Fatalf("POST code=%d enabled=%v body=%s", rec.Code, enabled, rec.Body.String())
	}

	// POST without enabled field returns 400
	req = httptest.NewRequest("POST", "/api/v1/policy/remote-monitor", strings.NewReader(`{}`))
	req.Host = "127.0.0.1:8096"
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("missing enabled got %d", rec.Code)
	}
}
