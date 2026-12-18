package localapi

import (
	"context"
	"github.com/mynet-club/mynet_agent/shared/upgradeprotocol"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
