package localapi

import (
	"context"
	"github.com/mynet-club/mynet_agent/shared/upgradeprotocol"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPU13PlanReadOnlyRoute(t *testing.T) {
	s := NewServer(Config{})
	calls := 0
	s.UpgradePlan = func(ch, pkg string) (any, error) {
		calls++
		if ch != "beta" || pkg != "gnb" {
			t.Fatalf("unexpected args %q %q", ch, pkg)
		}
		return map[string]string{"plan_id": "p", "health": "healthy"}, nil
	}
	for _, tc := range []struct {
		method, query string
		status        int
	}{
		{"GET", "?channel=beta&package=gnb", http.StatusOK},
		{"GET", "?channel=absent", http.StatusBadRequest},
		{"POST", "?channel=beta&package=gnb", http.StatusMethodNotAllowed},
	} {
		rec := httptest.NewRecorder()
		s.mux.ServeHTTP(rec, httptest.NewRequest(tc.method, "/api/v1/upgrade/plan"+tc.query, nil))
		if rec.Code != tc.status {
			t.Fatalf("%s %s: %d %s", tc.method, tc.query, rec.Code, rec.Body.String())
		}
		if rec.Code == http.StatusOK && !strings.Contains(rec.Body.String(), `"plan_id":"p"`) {
			t.Fatal(rec.Body.String())
		}
	}
	if calls != 1 {
		t.Fatalf("unexpected planner calls: %d", calls)
	}
}

func TestPU16ExecutionRequiresOperatorBearerAndConfirmation(t *testing.T) {
	s := NewServer(Config{Token: "browser-session"})
	s.UpgradeOperatorToken = strings.Repeat("t", 32)
	calls := 0
	s.UpgradeExecuteV2 = func(_ context.Context, action string, req upgradeprotocol.ExecuteRequest) (any, error) {
		calls++
		if action == "run" && req.PlanID != "plan-1" {
			t.Fatal("unexpected plan")
		}
		if action == "rollback" && req.Generation != "generation-1" {
			t.Fatal("unexpected generation")
		}
		if !req.Confirmed || req.Key != "key-1" {
			t.Fatal("unexpected execute flags")
		}
		return map[string]string{"transaction_id": "txn-1"}, nil
	}
	for _, tc := range []struct {
		path, body, bearer, remote string
		status                     int
	}{
		{"run", `{"plan_id":"plan-1","idempotency_key":"key-1","confirmed":true}`, "", "127.0.0.1:1234", 403},
		{"run", `{"plan_id":"plan-1","idempotency_key":"key-1","confirmed":true}`, s.UpgradeOperatorToken, "192.0.2.1:1234", 403},
		{"run", `{"plan_id":"plan-1","idempotency_key":"key-1","confirmed":false}`, s.UpgradeOperatorToken, "127.0.0.1:1234", 400},
		{"run", `{"plan_id":"plan-1","idempotency_key":"key-1","confirmed":true}`, s.UpgradeOperatorToken, "127.0.0.1:1234", 200},
		{"rollback", `{"generation":"generation-1","idempotency_key":"key-1","confirmed":true}`, s.UpgradeOperatorToken, "127.0.0.1:1234", 200},
	} {
		req := httptest.NewRequest("POST", "http://localhost/api/v1/upgrade/"+tc.path, strings.NewReader(tc.body))
		req.RemoteAddr = tc.remote
		req.Header.Set("Authorization", "Bearer "+tc.bearer)
		req.AddCookie(&http.Cookie{Name: AuthCookieName, Value: s.Token()})
		rec := httptest.NewRecorder()
		s.mux.ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Errorf("%s returned %d, want %d: %s", tc.path, rec.Code, tc.status, rec.Body.String())
		}
	}
	if calls != 2 {
		t.Fatalf("updater called %d times", calls)
	}
}

func TestBrowserUpgradeGrant(t *testing.T) {
	s := NewServer(Config{Token: "browser-session"})
	s.UpgradeOperatorToken = strings.Repeat("a", 32)
	s.UpgradeStatus = func() UpgradeStatusResponse { return UpgradeStatusResponse{Channel: "beta"} }
	s.UpgradeExecuteV2 = func(_ context.Context, action string, req upgradeprotocol.ExecuteRequest) (any, error) {
		if action != "run" || req.Package != "gnb" || !req.Confirmed {
			t.Fatal(action, req)
		}
		return map[string]string{"phase": "QUEUED"}, nil
	}
	const origin = "http://127.0.0.1:8096"
	grant := upgradeprotocol.BrowserGrant(s.UpgradeOperatorToken, time.Now())
	for _, tc := range []struct {
		action, origin, remote, grant string
		status                        int
	}{
		{"run", origin, "127.0.0.1", grant, 200}, {"run", origin, "192.0.2.3", grant, 403}, {"rollback", origin, "127.0.0.1", grant, 403},
		{"run", "http://localhost:8096", "127.0.0.1", grant, 403}, {"run", origin, "127.0.0.1", upgradeprotocol.BrowserGrant(s.UpgradeOperatorToken, time.Now().Add(-11*time.Minute)), 403},
	} {
		req := httptest.NewRequest("POST", origin+"/api/v1/upgrade/"+tc.action, strings.NewReader(`{"plan_id":"test","package":"gnb","channel":"beta","confirmed":true}`))
		req.RemoteAddr = tc.remote + ":1234"
		req.Header.Set("Origin", tc.origin)
		req.Header.Set("X-MyNet-Upgrade-Grant", tc.grant)
		req.AddCookie(&http.Cookie{Name: AuthCookieName, Value: s.Token()})
		rec := httptest.NewRecorder()
		s.mux.ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Errorf("%s %s: %d %s", tc.action, tc.remote, rec.Code, rec.Body)
		}
	}
}

func TestDesktopApprovalBoundToLocalPlan(t *testing.T) {
	s := NewServer(Config{Token: "session"})
	s.UpgradeStatus = func() UpgradeStatusResponse { return UpgradeStatusResponse{Channel: "beta"} }
	s.UpgradePlan = func(string, string) (any, error) {
		return map[string]any{"plan_id": "test", "generation": "g", "channel": "beta", "expires_at": time.Now().Add(time.Minute), "strategy": "components", "changes": []map[string]string{{"package": "mynet-agent", "to": "2"}}}, nil
	}
	approved := false
	calls := 0
	s.DesktopConfirm = func(_ context.Context, msg string) error {
		calls++
		if !approved || !strings.Contains(msg, "mynet-agent") {
			return http.ErrNotSupported
		}
		return nil
	}
	req := httptest.NewRequest("POST", "http://127.0.0.1:8096/api/v1/upgrade/run", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("Origin", "http://127.0.0.1:8096")
	req.Header.Set("X-MyNet-Desktop-Confirm", "1")
	req.AddCookie(&http.Cookie{Name: AuthCookieName, Value: s.Token()})
	run := upgradeprotocol.ExecuteRequest{PlanID: "test", Channel: "beta", Generation: "g", Confirmed: true}
	if s.desktopUpgrade(req, run) {
		t.Fatal("cancellation ignored")
	}
	approved = true
	if !s.desktopUpgrade(req, run) {
		t.Fatal("valid approval rejected")
	}
	run.Generation = "stale"
	if s.desktopUpgrade(req, run) {
		t.Fatal("accepted old generation")
	}
	run.Generation = "g"
	req.Header.Set("Origin", "https://example.org")
	if s.desktopUpgrade(req, run) || calls != 2 {
		t.Fatal("untrusted request prompted")
	}
}

func TestLuCIPlanPreviewSharesOneReadAndDoesNotCacheAcrossRebind(t *testing.T) {
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	s := &Server{UpgradePlan: func(ch, pkg string) (any, error) {
		started <- struct{}{}
		<-release
		return "checked", nil
	}}
	check := func() string {
		r := httptest.NewRequest("GET", "/api/v1/upgrade/plan?background=1", nil)
		w := httptest.NewRecorder()
		s.handleUpgradePlan(w, r)
		return w.Body.String()
	}
	for i := 0; i < 3; i++ {
		if !strings.Contains(check(), `"checking":true`) {
			t.Fatal("expected outstanding check")
		}
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("worker did not start")
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(check(), "checked") {
		if time.Now().After(deadline) {
			t.Fatal("result not delivered")
		}
		time.Sleep(time.Millisecond)
	}
	if len(started) != 0 || !strings.Contains(check(), "checked") {
		t.Fatal("duplicate check")
	}
	s.bindingRevision.Add(1)
	if !strings.Contains(check(), `"checking":true`) {
		t.Fatal("stale result after rebind")
	}
}
