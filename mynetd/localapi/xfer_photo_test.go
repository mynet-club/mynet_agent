//go:build mynet_xfer && cgo

package localapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestXferPhotoPeerScope(t *testing.T) {
	s := NewServer(Config{Token: "fixture-only"})
	defer s.Close()
	s.xfer.scope.Node = "self"
	c := &mcpCredential{UserID: "1", TenantID: "7"}
	s.Relay = func(_ context.Context, method, path string, _ []byte) ([]byte, int, error) {
		if method != "GET" || path != "/api/v1/nodes" {
			t.Fatal(path)
		}
		return []byte(`{"success":true,"data":{"nodes":{"data":[
 {"node_id":"self","user_id":"1","node_ip":"10.0.0.1"},
 {"node_id":"other","user_id":"2","node_ip":"10.0.0.2"},
 {"node_id":"tenant","user_id":"1","tenant_id":"8","node_ip":"10.0.0.3"},
 {"node_id":"public","user_id":"1","node_ip":"8.8.8.8"},
 {"id":"mine","user_id":1,"tenant_id":7,"virtual_ip":"10.0.0.4"}
 ]}}}`), 200, nil
	}
	for _, node := range []string{"self", "other", "public", "tenant", "../", "unknown"} {
		if _, err := s.ownedPhotoPeer(context.Background(), c, node); err == nil {
			t.Fatal(node)
		}
	}
	if ip, err := s.ownedPhotoPeer(context.Background(), c, "mine"); err != nil || ip != "10.0.0.4" {
		t.Fatal(ip, err)
	}
}

func TestXferPanelBootstrap(t *testing.T) {
	s := NewServer(Config{Token: "fixture-only"})
	defer s.Close()
	h := s.withSecurity(http.HandlerFunc(s.handleXfer))
	req := httptest.NewRequest("GET", "http://127.0.0.1:8096/api/v1/xfer/open", nil)
	req.RemoteAddr = "127.0.0.1:4123"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 303 || len(w.Result().Cookies()) != 1 {
		t.Fatal(w.Code)
	}
	req.URL.Path = "/api/v1/xfer/panel"
	req.AddCookie(w.Result().Cookies()[0])
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "相册备份") {
		t.Fatal(w.Code)
	}
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
}
