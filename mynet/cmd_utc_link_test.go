package mynet

// mynet utc link —— CLI 只做开关/读状态，权威运行时归 mynetd（localapi）。

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUTCLinkCallsLocalAPI(t *testing.T) {
	var method, path, body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"success":true,"data":{"enabled":true,"configured":true,"running":true,"peers":[]}}`)
	}))
	defer srv.Close()
	old := utcLocalAPIBase
	utcLocalAPIBase = srv.URL
	defer func() { utcLocalAPIBase = old }()

	if rc := cmdUTCLink([]string{"on"}); rc != 0 {
		t.Fatalf("on rc=%d", rc)
	}
	if method != http.MethodPut || path != "/api/v1/utc/acceleration" || body != `{"enabled":true}` {
		t.Fatalf("on → %s %s %s", method, path, body)
	}

	if rc := cmdUTCLink([]string{"off"}); rc != 0 {
		t.Fatalf("off rc=%d", rc)
	}
	if method != http.MethodPut || path != "/api/v1/utc/acceleration" || body != `{"enabled":false}` {
		t.Fatalf("off → %s %s %s", method, path, body)
	}

	if rc := cmdUTCLink(nil); rc != 0 {
		t.Fatalf("status rc=%d", rc)
	}
	if method != http.MethodGet || path != "/api/v1/utc/status" {
		t.Fatalf("status → %s %s", method, path)
	}
}

func TestUTCLinkRejectsBadArgs(t *testing.T) {
	if rc := cmdUTCLink([]string{"bogus"}); rc != 2 {
		t.Fatalf("bad subcommand rc=%d", rc)
	}
	if rc := cmdUTCLink([]string{"on", "extra"}); rc != 2 {
		t.Fatalf("extra args rc=%d", rc)
	}
}

func TestUTCLinkReportsToggleFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"success":false,"reason_code":"UTC_TOGGLE_FAILED","message":"UTC 未配置：未找到 utcd.conf"}`)
	}))
	defer srv.Close()
	old := utcLocalAPIBase
	utcLocalAPIBase = srv.URL
	defer func() { utcLocalAPIBase = old }()

	if rc := cmdUTCLink([]string{"on"}); rc != 1 {
		t.Fatalf("toggle failure rc=%d", rc)
	}
}
