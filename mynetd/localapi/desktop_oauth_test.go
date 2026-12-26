package localapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestDesktopOAuthLocalBoundary(t *testing.T) {
	t.Setenv("MYNET_CONFIG_HOME", t.TempDir())
	for _, provider := range []string{"google", "github"} {
		t.Run(provider, func(t *testing.T) {
			s := newTestServer(t)
			var saved LoginSession
			s.SaveLoginSession = func(state LoginSession) error { saved = state; return nil }
			s.DeviceFingerprint = func() string { return "desktop-test" }
			proof, ticket := strings.Repeat("b", 64), strings.Repeat("a", 64)
			state := strings.Repeat("c", 64)
			base := map[string]string{"google": "https://accounts.google.com/o/oauth2/v2/auth", "github": "https://github.com/login/oauth/authorize"}[provider]
			scope := map[string]string{"google": "openid email profile", "github": "read:user user:email"}[provider]
			authURL := base + "?client_id=test&response_type=code&scope=" + url.QueryEscape(scope) + "&code_challenge=challenge&code_challenge_method=S256&state=" + state + "&redirect_uri=http://127.0.0.1:8096/oauth/" + provider + "/callback"
			gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/relay" || r.Header.Get("X-Tenant-ID") != "123" || r.Header.Get("Accept") != "application/json" || strings.Contains(r.RequestURI, proof) {
					t.Error("wrong relay or tenant")
				}
				action := strings.TrimPrefix(r.URL.Query().Get("path"), desktopPrefix)
				if action == "providers" {
					if r.Method != "GET" {
						t.Error("providers requires GET")
					}
					ioBody := map[string]any{"providers": []string{"google", "github", "other"}}
					json.NewEncoder(w).Encode(ioBody)
					return
				}
				var body map[string]string
				if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&body) != nil {
					t.Error("expected POST JSON")
				}
				if action == "start" {
					if body["provider"] != provider || len(body) != 1 {
						t.Error("wrong provider")
					}
					w.WriteHeader(201)
					json.NewEncoder(w).Encode(map[string]any{"ticket": ticket, "proof": proof, "authorize_url": authURL, "expires_in": 180})
					return
				}
				if body["proof"] != proof || body["ticket"] != ticket {
					t.Error("wrong claim body")
				}
				switch action {
				case "complete":
					if r.Header.Get("X-Device-Fingerprint") != "desktop-test" {
						t.Error("missing device fingerprint")
					}
					if body["code"] != "ok" || body["state"] != state || len(body) != 4 {
						t.Error("incorrect exchange")
					}
					w.Write([]byte(`{"status":"completed","session":{"user":{"user_id":991122334455667799,"email":"test@example.org"},"tenant_id":"123","auth_token":"fixture-access","refresh_token":"fixture-refresh"}}`))
				case "cancel":
					w.Write([]byte(`{"status":"cancelled"}`))
				default:
					t.Error("unrecognized action")
				}
			}))
			defer gw.Close()
			t.Setenv("MYNET_GATEWAYS", gw.URL)
			post := func(path, body string, code int) string {
				r := wizardReq(t, s, http.MethodPost, "/api/v1/wizard/oauth/loopback/"+path, body)
				out := r.Body.String()
				if r.Code != code || strings.Contains(out, proof) || strings.Contains(out, "fixture-") {
					t.Fatalf("unexpected response for %s, status %d", path, r.Code)
				}
				if code == 429 && r.Header().Get("Retry-After") != "5" {
					t.Fatal("missing backoff")
				}
				return out
			}
			if got := post("providers", `{"tenant_id":"123"}`, 200); strings.Contains(got, "other") || !strings.Contains(got, "github") {
				t.Fatal(got)
			}
			post("start", `{"tenant_id":"123","provider":"other"}`, 400)
			start := func() string {
				var result struct {
					Data map[string]string `json:"data"`
				}
				if err := json.Unmarshal([]byte(post("start", `{"tenant_id":"123","provider":"`+provider+`"}`, 200)), &result); err != nil {
					t.Fatal(err)
				}
				if result.Data["authorize_url"] != authURL || len(result.Data) != 2 {
					t.Fatal("invalid UI payload")
				}
				return `{"handle":"` + result.Data["handle"] + `"}`
			}
			body := start()
			post("cancel", body, 200)
			post("wait", body, 410)
			callback := func(channel, query string, want int) {
				req := httptest.NewRequest("GET", "http://"+loopback+"/oauth/"+channel+"/callback?"+query, nil)
				req.RemoteAddr = "127.0.0.1:55232"
				w := httptest.NewRecorder()
				s.withSecurity(s.mux).ServeHTTP(w, req)
				if len(w.Result().Cookies()) != 0 || w.Code != want || strings.Contains(w.Body.String(), state) {
					t.Fatalf("callback %d want %d", w.Code, want)
				}
			}
			query := "state=" + state + "&code=ok"
			callback(provider, query, 400)
			body = start()
			callback(provider, "state=wrong&code=ok", 400)
			callback(provider, query+"&code=again", 400)
			other := "github"
			if provider == "github" {
				other = "google"
			}
			callback(other, query, 410)
			callback(provider, query, 303)
			callback(provider, query, 410)
			post("wait", body, 200)
			if saved.UserID != "991122334455667799" || saved.Token != "fixture-access" || saved.RefreshToken != "fixture-refresh" || saved.TenantID != "123" { // GUARD-OK 本机 httptest 模拟响应断言，无真实凭据
				t.Fatal("session mismatch")
			}
			post("wait", body, 410)
			body = start()
			callback(provider, "state="+state+"&error=access_denied", 303)
			post("wait", body, 403)
		})
	}
}

func TestDesktopOAuthRejectsWrongTenant(t *testing.T) {
	s := newTestServer(t)
	s.SaveLoginSession = func(LoginSession) error { t.Fatal("unexpected login"); return nil }
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"completed","session":{"user":{"user_id":11},"tenant_id":"999","auth_token":"a","refresh_token":"r"}}`))
	}))
	defer gw.Close()
	l := testLoopback(s, gw.URL, time.Minute)
	l.callback <- "ok"
	r := wizardReq(t, s, "POST", "/api/v1/wizard/oauth/loopback/wait", `{"handle":"test.handle"}`)
	if r.Code != 502 {
		t.Fatal(r.Code)
	}
}

func testLoopback(s *Server, gateway string, ttl time.Duration) *desktopLogin {
	l := &desktopLogin{tenant: "123", gateway: gateway, expires: time.Now().Add(ttl), handle: "test.handle", state: "test", callback: make(chan string, 1)}
	l.done, l.stop = context.WithDeadline(context.Background(), l.expires)
	s.desktopLogins.Store("test", l)
	return l
}

func TestDesktopOAuthProviderStateRequiresContractURL(t *testing.T) {
	state := strings.Repeat("e", 64)
	valid := "https://accounts.google.com/o/oauth2/v2/auth?client_id=test&response_type=code&scope=openid+email+profile&code_challenge=challenge&code_challenge_method=S256&state=" + state + "&redirect_uri=http://127.0.0.1:8096/oauth/google/callback"
	if got := providerState(valid, "google"); got != state {
		t.Fatalf("valid Google URL rejected: %q", got)
	}
	for _, bad := range []string{
		strings.Replace(valid, "response_type=code", "response_type=token", 1),
		strings.Replace(valid, "scope=openid+email+profile", "scope=openid", 1),
		strings.Replace(valid, "code_challenge_method=S256", "code_challenge_method=plain", 1),
		strings.Replace(valid, "redirect_uri=http://127.0.0.1:8096/oauth/google/callback", "redirect_uri=http://localhost:8096/oauth/google/callback", 1),
		strings.Replace(valid, "state="+state, "state=short", 1),
		strings.Replace(valid, "response_type=code", "response_type=code&response_type=code", 1),
	} {
		if got := providerState(bad, "google"); got != "" {
			t.Fatalf("invalid URL accepted: %q", bad)
		}
	}
	if got := providerState(valid, "github"); got != "" {
		t.Fatal("Google URL accepted for GitHub")
	}
}

func TestDesktopOAuthCancelAndExpiry(t *testing.T) {
	t.Setenv("MYNET_CONFIG_HOME", t.TempDir())
	s := newTestServer(t)
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("path") != desktopPrefix+"cancel" {
			t.Error("unexpected exchange")
		}
		w.Write([]byte(`{"status":"cancelled"}`))
	}))
	defer gw.Close()
	post := func(action string) int {
		return wizardReq(t, s, "POST", "/api/v1/wizard/oauth/loopback/"+action, `{"handle":"test.handle"}`).Code
	}
	testLoopback(s, gw.URL, 10*time.Millisecond)
	if post("wait") != 410 {
		t.Fatal("expected timeout")
	}
	l := testLoopback(s, gw.URL, time.Minute)
	result := make(chan int, 1)
	go func() { result <- post("wait") }()
	for !l.waiting.Load() {
		select {
		case <-time.After(time.Millisecond):
		case <-l.done.Done():
			t.Fatal("wait never started")
		}
	}
	if post("wait") != 409 || post("cancel") != 200 || <-result != 410 {
		t.Fatal("cancel must wake single waiter")
	}
}

func TestDesktopOAuthWaitDisconnectCancelsCloudTicket(t *testing.T) {
	t.Setenv("MYNET_CONFIG_HOME", t.TempDir())
	s := newTestServer(t)
	proof, ticket, state := strings.Repeat("b", 64), strings.Repeat("a", 64), strings.Repeat("d", 64)
	authURL := "https://accounts.google.com/o/oauth2/v2/auth?client_id=test&response_type=code&scope=openid+email+profile&code_challenge=challenge&code_challenge_method=S256&state=" + state + "&redirect_uri=http://127.0.0.1:8096/oauth/google/callback"
	cancelled := make(chan struct{}, 1)
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch strings.TrimPrefix(r.URL.Query().Get("path"), desktopPrefix) {
		case "providers":
			w.Write([]byte(`{"providers":["google"]}`))
		case "start":
			w.WriteHeader(201)
			json.NewEncoder(w).Encode(map[string]any{"ticket": ticket, "proof": proof, "authorize_url": authURL, "expires_in": 180})
		case "cancel":
			cancelled <- struct{}{}
			w.Write([]byte(`{"status":"cancelled"}`))
		default:
			t.Error("unexpected exchange")
		}
	}))
	defer gw.Close()
	t.Setenv("MYNET_GATEWAYS", gw.URL)

	var start struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(wizardReq(t, s, http.MethodPost, "/api/v1/wizard/oauth/loopback/start",
		`{"tenant_id":"123","provider":"google"}`).Body.Bytes(), &start); err != nil {
		t.Fatal(err)
	}
	body := `{"handle":"` + start.Data["handle"] + `"}`

	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodPost, "/api/v1/wizard/oauth/loopback/wait", strings.NewReader(body)).WithContext(ctx)
	req.Host = "127.0.0.1:8096"
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		s.mux.ServeHTTP(rec, req)
		close(done)
	}()
	v, ok := s.desktopLogins.Load(state)
	if !ok {
		t.Fatal("start did not retain loopback state")
	}
	login := v.(*desktopLogin)
	deadline := time.Now().Add(time.Second)
	for !login.waiting.Load() {
		if time.Now().After(deadline) {
			t.Fatal("wait never started")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
		if rec.Code != 410 {
			t.Fatalf("wait status=%d", rec.Code)
		}
	case <-time.After(time.Second):
		t.Fatal("wait did not return")
	}
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("wait disconnect did not cancel cloud ticket")
	}
}

func TestDesktopOAuthCallbackBoundary(t *testing.T) {
	s := newTestServer(t)
	for _, addr := range []string{"127.0.0.1:8096", "example.org"} {
		req := httptest.NewRequest("GET", "http://"+addr+"/oauth/google/callback", nil)
		if addr != "127.0.0.1:8096" {
			req.RemoteAddr = "127.0.0.1:55123"
		}
		rec := httptest.NewRecorder()
		s.mux.ServeHTTP(rec, req)
		if rec.Code != 403 {
			t.Fatal(rec.Code)
		}
	}
}
