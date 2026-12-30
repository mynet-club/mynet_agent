package localapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

func TestProxyGatewayDNSGetAndPost(t *testing.T) {
	dir := t.TempDir()
	s := NewServer(Config{ProxyConfDir: dir})
	wireProxyStore(s)
	st := &domain.ProxyIntentState{Local: &domain.StampedProxyPolicy{Policy: samplePolicy()}}
	if err := s.ProxySave(dir, st); err != nil {
		t.Fatal(err)
	}

	var gotSetArgv []string
	applyCalls := 0
	s.Ops = func(argv []string) (any, error) {
		cmd := strings.Join(argv, " ")
		switch {
		case cmd == "dns gateway status --json":
			return map[string]any{
				"stdout": `{"config":{"mode":"takeover","listen_addr":"127.0.0.1:1953","upstream_mode":"smart"},"chain":{"takeover":true,"summary":"dnsmasq[53] -> mynet[1953] -> [direct: 223.5.5.5 | clean: 10.8.0.1]"}}`,
			}, nil
		case strings.HasPrefix(cmd, "dns gateway set "):
			gotSetArgv = append([]string{}, argv...)
			return map[string]any{
				"stdout": `{"config":{"mode":"takeover","listen_addr":"127.0.0.1:1953","upstream_mode":"all","unified_upstreams":["127.0.0.1:6553"]},"chain":{"takeover":true,"summary":"dnsmasq[53] -> mynet[1953] -> [127.0.0.1:6553(smartdns)]"}}`,
			}, nil
		case cmd == "config form --json":
			return map[string]any{"stdout": `{"mode":"gw"}`}, nil
		case cmd == "proxy apply":
			applyCalls++
			return map[string]any{"stdout": "ok"}, nil
		default:
			t.Fatalf("unexpected ops argv: %v", argv)
			return nil, nil
		}
	}

	// 1. GET /api/v1/plugin/proxy/gateway-dns 返回链路视图
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/plugin/proxy/gateway-dns", nil))
	if w.Code != 200 {
		t.Fatalf("GET status=%d body=%s", w.Code, w.Body.String())
	}
	var getResp struct {
		Success bool `json:"success"`
		Data    struct {
			Chain struct {
				Summary string `json:"summary"`
			} `json:"chain"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &getResp); err != nil || !getResp.Success || !strings.Contains(getResp.Data.Chain.Summary, "dnsmasq[53] -> mynet[1953]") {
		t.Fatalf("GET missing chain summary: %s", w.Body.String())
	}

	// 2. POST 非法枚举被 400 拒绝
	w = httptest.NewRecorder()
	s.mux.ServeHTTP(w, httptest.NewRequest("POST", "/api/v1/plugin/proxy/gateway-dns", strings.NewReader(`{"mode":"bogus"}`)))
	if w.Code != 400 {
		t.Fatalf("invalid mode expected 400, got %d: %s", w.Code, w.Body.String())
	}

	// 3. POST 合法配置：落盘 + 同步本地意图 + 触发 proxy apply
	w = httptest.NewRecorder()
	body := `{"mode":"takeover","upstream_mode":"all","unified_upstreams":["127.0.0.1:6553"]}`
	s.mux.ServeHTTP(w, httptest.NewRequest("POST", "/api/v1/plugin/proxy/gateway-dns", strings.NewReader(body)))
	if w.Code != 200 {
		t.Fatalf("POST status=%d body=%s", w.Code, w.Body.String())
	}
	if applyCalls != 1 {
		t.Fatalf("expected 1 proxy apply call, got %d", applyCalls)
	}
	joined := strings.Join(gotSetArgv, " ")
	if !strings.Contains(joined, "--upstream-mode all") || !strings.Contains(joined, "--unified 127.0.0.1:6553") {
		t.Fatalf("unexpected set argv: %s", joined)
	}
	var resp struct {
		Success bool           `json:"success"`
		Data    map[string]any `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || !resp.Success || resp.Data["applied"] != true {
		t.Fatalf("unexpected response: %s", w.Body.String())
	}
	reloaded, err := s.ProxyLoad(dir)
	if err != nil || reloaded.Local == nil || reloaded.Local.Policy.DNS == nil || reloaded.Local.Policy.DNS.Gateway == nil {
		t.Fatalf("expected GatewayDNSConfig persisted to local policy, got %+v err=%v", reloaded, err)
	}
	if reloaded.Local.Policy.DNS.Gateway.UpstreamMode != domain.GatewayDNSUpstreamAll {
		t.Fatalf("persisted upstream_mode=%q, want all", reloaded.Local.Policy.DNS.Gateway.UpstreamMode)
	}
}

func TestLegacyGatewayWriteConflict(t *testing.T) {
	s := &Server{BeginLegacyGatewayWrite: func() (func(), error) { return nil, errors.New("REVISION_CONFLICT") }}
	w := httptest.NewRecorder()
	s.handleAcceleration(w, httptest.NewRequest("PUT", "/", nil))
	if w.Code != 409 {
		t.Fatal(w.Code)
	}
	for _, h := range []http.HandlerFunc{s.postPluginProxy, s.postProxySources, s.handleProxyGatewayDNS, s.handleAccelerationApply} {
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest("POST", "/", nil))
		if w.Code != 409 {
			t.Fatal(w.Code)
		}
	}
}
