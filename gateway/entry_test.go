package gateway

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTrustedEntry(t *testing.T) {
	secret := strings.Repeat("t", 32)
	for _, tc := range []struct {
		name, configured, key string
		want                  int
	}{
		{"required", secret, "", 403}, {"wrong", secret, "x", 403}, {"disabled", "", secret, 503}, {"trusted", secret, secret, 204},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{EntrySecret: tc.configured}
			req := httptest.NewRequest("GET", "https://gw-example.mynet.club/v1/node/connect", nil)
			req.Header.Set(hopKey, tc.key)
			req.Header.Set("X-MyNet-Verified-External-Host", "gw.example.com")
			req.Header.Set("X-MyNet-Hop-External", "untrusted.example")
			req.Header.Set("X-Original-Host", "untrusted.example")
			rec := httptest.NewRecorder()
			s.fromEntry(func(w http.ResponseWriter, r *http.Request) {
				if len(r.Header) != 0 {
					t.Error("identity headers survived")
				}
				upstream := httptest.NewRequest("GET", "http://127.0.0.1/", nil).WithContext(r.Context())
				s.forwardEntry(upstream)
				if upstream.Host != req.Host || upstream.Header.Get("X-MyNet-Hop-External") != "gw.example.com" || upstream.Header.Get(hopKey) != secret {
					t.Error("incorrect entry context")
				}
				w.WriteHeader(204)
			})(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status=%d", rec.Code)
			}
		})
	}
}

func TestVerifiedSourceAndSeparateUDP(t *testing.T) {
	var got http.Header
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.Header().Set(VerifiedHeader, "42")
		w.Header().Set("X-MyNet-Probe-Scope", "2/3/up")
		w.Header().Set("X-MyNet-Probe-Host", "forged.example")
	}))
	defer backend.Close()
	s := NewServer(backend.URL, "")
	s.EntrySecret = strings.Repeat("t", 32)
	s.SampleUDP = true
	for _, host := range []string{"", "probe-dsplat.mynet.club"} {
		s.ProbeHost = host
		r := httptest.NewRequest("POST", "/v1/relay?path=/api/v1/node/heartbeat", nil)
		r.Host = "gw-dsplat.mynet.club"
		r.Header.Set(hopKey, s.EntrySecret)
		r.Header.Set("X-MyNet-Verified-External-Host", "gwmn.dsplat.com")
		r.Header.Set("X-MyNet-Verified-Client-IP", "2001:db8::42")
		for _, h := range []string{"X-Forwarded-For", "X-Real-IP", "CF-Connecting-IP", "Forwarded", "X-MyNet-Hop-Client-IP"} {
			r.Header.Set(h, "192.0.2.99")
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != 200 || got.Get("X-Real-IP") != "2001:db8::42" || got.Get("X-Forwarded-For") != "2001:db8::42" || got.Get("X-MyNet-Hop-Client-IP") != "2001:db8::42" || got.Get("CF-Connecting-IP") != "" || got.Get("Forwarded") != "" || got.Get("X-Forwarded-Proto") != "https" {
			t.Fatalf("source attribution failed, status %d", w.Code)
		}
		if w.Header().Get("X-MyNet-Probe-Host") != host || (w.Header().Get("X-MyNet-Probe-Pair") != "") != (host != "") {
			t.Fatal("unexpected UDP target")
		}
	}
}
