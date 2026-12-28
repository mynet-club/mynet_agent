package localapi

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSmartGatewayDispatch(t *testing.T) {
	calls := 0
	s := &Server{}
	s.ExecStdin = func(args []string, stdin string) (map[string]any, error) {
		calls++
		if strings.Join(args, " ") != "proxy gateway plan" || stdin != "{\"base_revision\":4}" {
			t.Fatalf("unexpected dispatch %q %s", args, stdin)
		}
		return map[string]any{"stdout": `{"failure":"REVISION_CONFLICT"}`}, nil
	}
	for _, row := range []struct {
		verb, op, body string
		code           int
	}{
		{"GET", "confirm", "", 405}, {"POST", "startup", "{}", 404}, {"POST", "plan", "{", 400}, {"POST", "plan", `{"base_revision":4}`, 409},
	} {
		w := httptest.NewRecorder()
		s.handleSmartGateway(w, httptest.NewRequest(row.verb, "/api/v1/smart-gateway/"+row.op, strings.NewReader(row.body)))
		if w.Code != row.code {
			t.Fatalf("%s got %d", row.op, w.Code)
		}
	}
	if calls != 1 {
		t.Fatal("invalid request dispatched")
	}
}

func TestSmartGatewayFormalRoutingAndSecurity(t *testing.T) {
	s := NewServer(Config{AllowedHosts: []string{"gw.example.test"}})
	dnsNotified := 0
	s.OnGatewayDNSChanged = func() { dnsNotified++ }
	s.ExecStdin = func(args []string, stdin string) (map[string]any, error) {
		return map[string]any{"stdout": `{"revision":2,"result":"ok"}`}, nil
	}
	h := s.withSecurity(s.mux)

	// 1. Loopback LuCI rpcd call (no Origin header) to GET state succeeds without triggering DNS reconcile.
	req := httptest.NewRequest("GET", "http://127.0.0.1:8096/api/v1/smart-gateway/state", nil)
	req.Host = "127.0.0.1:8096"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 || dnsNotified != 0 {
		t.Fatalf("loopback GET state: code=%d dnsNotified=%d body=%s", w.Code, dnsNotified, w.Body.String())
	}

	// 2. Loopback POST trial succeeds and triggers OnGatewayDNSChanged.
	req = httptest.NewRequest("POST", "http://127.0.0.1:8096/api/v1/smart-gateway/trial", strings.NewReader(`{"base_revision":1}`))
	req.Host = "127.0.0.1:8096"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 || dnsNotified != 1 {
		t.Fatalf("loopback POST trial: code=%d dnsNotified=%d body=%s", w.Code, dnsNotified, w.Body.String())
	}

	// 3. Untrusted Host rejected with 403.
	req = httptest.NewRequest("GET", "http://evil.example/api/v1/smart-gateway/state", nil)
	req.Host = "evil.example"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatalf("untrusted host: got %d want 403", w.Code)
	}

	// 4. Untrusted Origin rejected with 403.
	req = httptest.NewRequest("POST", "http://127.0.0.1:8096/api/v1/smart-gateway/revert", strings.NewReader(`{"operation_id":"op1"}`))
	req.Host = "127.0.0.1:8096"
	req.Header.Set("Origin", "https://evil.example")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatalf("untrusted origin: got %d want 403", w.Code)
	}

	// 5. AllowedHost + matching Origin succeeds and triggers OnGatewayDNSChanged on revert.
	req = httptest.NewRequest("POST", "https://gw.example.test/api/v1/smart-gateway/revert", strings.NewReader(`{"operation_id":"op1"}`))
	req.Host = "gw.example.test"
	req.Header.Set("Origin", "https://gw.example.test")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 || dnsNotified != 2 {
		t.Fatalf("allowed host POST revert: code=%d dnsNotified=%d", w.Code, dnsNotified)
	}
}
