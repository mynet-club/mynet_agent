package localapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDesktopUpgradeClaim(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	s := newTrustedTestServer()
	defer s.Close()
	old := mcpRemoteExecOverride
	defer func() { mcpRemoteExecOverride = old }()
	writes := 0
	mcpRemoteExecOverride = func(_ context.Context, _, _ string, _ int, _, _, script string) (string, error) {
		if strings.Contains(script, " apply ") {
			writes++
		}
		p := upgradeProof{Node: "17", Version: "1.0.0", Target: "1.0.1", Public: strings.Repeat("a", 64), Storage: strings.Repeat("b", 64), Healthy: true, Channel: "beta", Platform: "linux/amd64", Plan: strings.Repeat("c", 64)}
		data, _ := json.Marshal(p)
		return string(data), nil
	}
	post := func(path, body, origin, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "http://127.0.0.1:8096"+path, strings.NewReader(body))
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("Content-Type", "application/json")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		s.mux.ServeHTTP(rec, req)
		return rec
	}
	preview := func(origin string) netArgs {
		r := post("/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"remote_upgrade","arguments":{"target":"root@192.168.0.2","component":"agent","channel":"beta","confirm":false}}}`, origin, "")
		return decodeJSONMap(t, r.Body.Bytes())["result"].(netArgs)["structuredContent"].(netArgs)
	}
	const path = "/api/v1/assistant/operations/claim-upgrade"
	token := s.assistantToken
	if preview("http://127.0.0.1:8096")["preview_only"] != true || post(path, "", "", token).Code != 204 {
		t.Fatal("browser preview leaked")
	}
	m := preview("")
	if m["desktop_confirmation_requested"] != true || m["preview_only"] != true || writes != 0 {
		t.Fatal(m)
	}
	if preview("")["code"] != "upgrade_in_progress" {
		t.Fatal("duplicate prompt")
	}
	if post(path, "", "", "").Code != 401 || post(path, "", "http://127.0.0.1:8096", token).Code != 403 {
		t.Fatal("untrusted claim")
	}
	r := post(path, "", "", token)
	if r.Code != 200 || decodeJSONMap(t, r.Body.Bytes())["operation_id"] != m["operation_id"] || strings.Contains(r.Body.String(), "nonce") || post(path, "", "", token).Code != 204 || writes != 0 {
		t.Fatal("claim not single-use")
	}
	out, status, _ := confirmAndExecutePreview(t, s, m, "idem-"+networkID())
	if status != 200 || writes != 1 {
		t.Fatal(status, out)
	}
	confirmAndExecutePreview(t, s, m, "idem-"+networkID())
	if writes != 1 {
		t.Fatal("replay")
	}
	m = preview("")
	id := m["operation_id"].(string)
	if v := workflow(t, s, "verify_operation", netArgs{"operation_id": id, "_owner": "|"}); v["state"] != "awaiting_confirm" {
		t.Fatal(v)
	}
	if post("/api/v1/assistant/operations/cancel", `{"operation_id":"`+id+`","actor_id":"local-user","session_id":"local-session"}`, "", token).Code != 200 {
		t.Fatal("cancel failed")
	}
	if v := workflow(t, s, "verify_operation", netArgs{"operation_id": m["network_operation_id"], "_owner": "|"}); v["state"] != "cancelled" || writes != 1 {
		t.Fatal(v)
	}
	m = preview("")
	s.opManager().ops[m["operation_id"].(string)].ExpiresAt = time.Now().Add(-time.Minute)
	if post(path, "", "", token).Code != 204 {
		t.Fatal("expired claim")
	}
}

type routerReadTransport func(*http.Request) (*http.Response, error)

func (rt routerReadTransport) RoundTrip(r *http.Request) (*http.Response, error) { return rt(r) }
func TestRouterReadRetry(t *testing.T) {
	for _, status := range []int{503, 404, 200} {
		n := 0
		client := &http.Client{Transport: routerReadTransport(func(r *http.Request) (*http.Response, error) {
			n++
			if r.Method != "GET" {
				t.Fatal("unexpected write")
			}
			code := status
			if n == 2 {
				code = 200
			}
			return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader("body"))}, nil
		})}
		_, err := fetchRouterFileWith(client, "/fixture", 4)
		if (status == 404) != (err != nil) || (status == 503 && n != 2) || (status != 503 && n != 1) {
			t.Fatal(status, n, err)
		}
	}
}
