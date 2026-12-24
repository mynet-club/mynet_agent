//go:build linux || darwin

package mynet

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMobileUTCRequest(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/utc/pair-requests" || r.Method != "POST" || r.Header.Get("X-Tenant-ID") != "42" {
			t.Error("unexpected request")
		}
		http.Error(w, "internal details", 503)
	}))
	defer s.Close()
	m := MobileUTC{Current: func() bool { return false }}
	if err := m.request(nil, "POST", "pair-requests", nil, nil); err != errUTCAccount {
		t.Fatal("stale account accepted")
	}
	m.Current = func() bool { return true }
	err := m.request(&backClient{base: s.URL, hc: s.Client(), tenant: "42"}, "POST", "pair-requests", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "稍后重试") || strings.Contains(err.Error(), "internal details") {
		t.Fatal("unsafe or missing error")
	}
}
