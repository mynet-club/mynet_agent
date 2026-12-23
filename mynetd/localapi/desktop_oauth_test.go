package localapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDesktopOAuthLocalBoundary(t *testing.T) {
	for _, provider := range []string{"google", "github"} {
		t.Run(provider, func(t *testing.T) {
			s := newTestServer(t)
			var saved LoginSession
			s.SaveLoginSession = func(state LoginSession) error { saved = state; return nil }
			s.DeviceFingerprint = func() string { return "desktop-test" }
			proof, ticket := strings.Repeat("b", 64), strings.Repeat("a", 64)
			authURL := "https://api.mynet.club/api/v1/auth/desktop/authorize/" + ticket
			polls := 0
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
					json.NewEncoder(w).Encode(map[string]any{"ticket": ticket, "proof": proof, "digits": "123456", "authorize_url": authURL, "expires_in": 180, "interval": 2})
					return
				}
				if len(body) != 2 || body["proof"] != proof || body["ticket"] != ticket {
					t.Error("wrong claim body")
				}
				switch action {
				case "poll":
					if r.Header.Get("X-Device-Fingerprint") != "desktop-test" {
						t.Error("missing device fingerprint")
					}
					polls++
					switch polls {
					case 1:
						w.Header().Set("Retry-After", "5")
						w.WriteHeader(429)
					case 2:
						w.Write([]byte(`{"status":"pending"}`))
					default:
						w.Write([]byte(`{"status":"completed","session":{"user":{"user_id":991122334455667799,"email":"test@example.org"},"tenant_id":"123","auth_token":"fixture-access","refresh_token":"fixture-refresh"}}`))
					}
				case "cancel":
					w.Write([]byte(`{"status":"cancelled"}`))
				default:
					t.Error("unrecognized action")
				}
			}))
			defer gw.Close()
			t.Setenv("MYNET_GATEWAYS", gw.URL)
			post := func(path, body string, code int) string {
				r := wizardReq(t, s, http.MethodPost, "/api/v1/wizard/oauth/"+path, body)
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
				if result.Data["digits"] != "123456" || result.Data["authorize_url"] != authURL || len(result.Data) != 3 {
					t.Fatal("invalid UI payload")
				}
				return `{"handle":"` + result.Data["handle"] + `"}`
			}
			body := start()
			post("cancel", body, 200)
			post("poll", body, 410)
			body = start()
			post("poll", body, 429)
			post("poll", body, 200)
			if saved.Token != "" {
				t.Fatal("pending should not save")
			}
			post("poll", body, 200)
			if saved.UserID != "991122334455667799" || saved.Token != "fixture-access" || saved.RefreshToken != "fixture-refresh" || saved.TenantID != "123" { // GUARD-OK 本机 httptest 模拟响应断言，无真实凭据
				t.Fatal("session mismatch")
			}
			post("poll", body, 410)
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
	s.desktopLogins.Store("test", desktopLogin{tenant: "123", gateway: gw.URL, expires: time.Now().Add(time.Minute)})
	r := wizardReq(t, s, "POST", "/api/v1/wizard/oauth/poll", `{"handle":"test"}`)
	if r.Code != 502 {
		t.Fatal(r.Code)
	}
}

func TestDesktopOAuthRejectsUnexpectedBrowserTargets(t *testing.T) {
	ticket := strings.Repeat("a", 64)
	for _, base := range []string{"http://api.mynet.club", "https://api.mynet.club.invalid", "https://evil@api.mynet.club", "https://api.mynet.club:8443", "https://api.mynet.club/other"} {
		if trustedDesktopURL(base+desktopPrefix+"authorize/"+ticket, ticket) {
			t.Fatal(base)
		}
	}
}

func TestDesktopOAuthConcurrentPollCancel(t *testing.T) {
	s := newTestServer(t)
	// The server arbitrates. A late pending/failed response must not resurrect a handle.
	arrived := make(chan struct{})
	cancelled := make(chan struct{})
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("path") == desktopPrefix+"poll" {
			close(arrived)
			select {
			case <-cancelled:
			case <-time.After(5 * time.Second):
				t.Error("cancel did not reach gateway")
			}
			w.WriteHeader(http.StatusConflict)
			return
		}
		close(cancelled)
		w.Write([]byte(`{"status":"cancelled"}`))
	}))
	defer gw.Close()
	s.desktopLogins.Store("race", desktopLogin{tenant: "123", gateway: gw.URL, expires: time.Now().Add(time.Minute)})
	const body = `{"handle":"race"}`
	done := make(chan int, 1)
	go func() { done <- wizardReq(t, s, "POST", "/api/v1/wizard/oauth/poll", body).Code }()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("poll timeout")
	}
	if wizardReq(t, s, "POST", "/api/v1/wizard/oauth/cancel", body).Code != 200 || <-done != 409 {
		t.Fatal("wrong claim outcome")
	}
	if wizardReq(t, s, "POST", "/api/v1/wizard/oauth/poll", body).Code != 410 {
		t.Fatal("cancelled handle still usable")
	}
}
