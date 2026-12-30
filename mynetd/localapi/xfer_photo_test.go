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

func TestXferRememberOnlyVerifiedReceiver(t *testing.T) {
	dest := photoDestination{Node: "desktop", Cert: strings.Repeat("a", 64)}
	x := xferService{root: t.TempDir(), photoTargets: map[string]photoDestination{"ok": dest, "failed": dest, "skip": dest, "wrong": dest}}
	for _, id := range []string{"failed", "skip", "wrong", "ok"} {
		status := xferMap{"target_id": "desktop", "committed_assets": float64(1), "state": "completed"}
		switch id {
		case "failed":
			status["state"] = "failed"
		case "skip":
			status["committed_assets"] = float64(0)
		case "wrong":
			status["target_id"] = "other"
		}
		if err := x.observePhotoDestination(id, status); err != nil {
			t.Fatal(err)
		}
		p := x.recentPhotoDestination()
		if id != "ok" && p != nil {
			t.Fatal(id)
		}
		if id == "ok" && (p == nil || *p != dest) {
			t.Fatal("missing verified destination")
		}
	}
	x.reset()
	if len(x.photoTargets) != 0 {
		t.Fatal("scope reset retained pending targets")
	}
}
