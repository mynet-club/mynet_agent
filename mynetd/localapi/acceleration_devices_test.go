package localapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

func writeAccelTestCredential(t *testing.T, home, token string) {
	t.Helper()
	confDir := filepath.Join(home, "conf")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{
		"token":     token,
		"user_id":   "100",
		"tenant_id": "200",
	})
	if err := os.WriteFile(filepath.Join(confDir, "credential.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAccelerationDevicesRequiresCloudLogin(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)

	s := NewServer(Config{ProxyConfDir: t.TempDir()})
	rr := httptest.NewRecorder()
	s.mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/v1/acceleration/devices", nil))

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("未登录应返回 401，实际 %d: %s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Success    bool   `json:"success"`
		NeedLogin  bool   `json:"need_login"`
		ReasonCode string `json:"reason_code"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Success || !resp.NeedLogin || resp.ReasonCode != "CLOUD_LOGIN_REQUIRED" {
		t.Fatalf("意外响应: %+v", resp)
	}
}

func TestAccelerationDevicesProxiesAuthoritativeCloudAPI(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	writeAccelTestCredential(t, home, "100|validtoken1234567890")

	s := NewServer(Config{ProxyConfDir: t.TempDir()})
	var gotMethod, gotPath string
	s.Relay = func(_ context.Context, method, backPath string, _ []byte) ([]byte, int, error) {
		gotMethod = method
		gotPath = backPath
		return []byte(`{"success":true,"data":{"capability":{"effective_enabled":true},"devices":[{"node_id":"501","node_name":"家里网关","access_source":"personal","access_source_label":"我的设备","online":true,"selectable":true}]}}`), http.StatusOK, nil
	}

	rr := httptest.NewRecorder()
	s.mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/v1/acceleration/devices?consumer_node_id=999", nil))

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	if gotMethod != http.MethodGet || gotPath != "/api/v1/acceleration/devices?consumer_node_id=999&include_offline=1" {
		t.Fatalf("relay mismatch: %s %s", gotMethod, gotPath)
	}
	if !bytes.Contains(rr.Body.Bytes(), []byte(`"家里网关"`)) {
		t.Fatalf("应原样透传权威列表，实际: %s", rr.Body.String())
	}
}

func TestAccelerationDeviceSelectRequiresLoginAndPromotesPreferredExit(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)

	s := NewServer(Config{ProxyConfDir: t.TempDir()})
	st := &domain.ProxyIntentState{
		Local: &domain.StampedProxyPolicy{
			Source:    domain.ProxySourceLocal,
			Revision:  1,
			UpdatedAt: time.Now(),
			Policy: domain.ProxyPolicy{
				Enabled:   true,
				LocalOnly: true,
				Role:      domain.ProxyRoleClient,
				Exits: []domain.ProxyExit{
					{NodeID: "101", Enabled: true, Weight: 10, Order: 1},
					{NodeID: "202", Enabled: true, Weight: 20, Order: 2},
				},
			},
		},
	}
	s.ProxyLoad = func(string) (*domain.ProxyIntentState, error) { return st, nil }
	s.ProxySave = func(_ string, next *domain.ProxyIntentState) error { st = next; return nil }

	// 1. 未登录时禁止切换
	rr := httptest.NewRecorder()
	s.mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/v1/acceleration/device", bytes.NewBufferString(`{"node_id":"202"}`)))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("未登录切换应 401，实际 %d: %s", rr.Code, rr.Body.String())
	}

	// 2. 登录后切换 202 为首选加速设备（经云端权威接口校验 selectable=true 后才允许写入）
	writeAccelTestCredential(t, home, "100|validtoken1234567890")
	s.Relay = func(_ context.Context, _, _ string, _ []byte) ([]byte, int, error) {
		return []byte(`{"success":true,"data":{"capability":{"effective_enabled":true},"devices":[{"node_id":"202","node_name":"办公室网关","selectable":true},{"node_id":"303","node_name":"离线网关","selectable":false,"unavailable_reason":"设备当前离线"}]}}`), http.StatusOK, nil
	}
	rr = httptest.NewRecorder()
	s.mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/v1/acceleration/device", bytes.NewBufferString(`{"node_id":"202"}`)))
	if rr.Code != http.StatusOK {
		t.Fatalf("切换失败 status=%d body=%s", rr.Code, rr.Body.String())
	}
	if len(st.Local.Policy.Exits) != 2 || st.Local.Policy.Exits[0].NodeID != "202" || st.Local.Policy.Exits[0].Order != 1 || st.Local.Policy.Exits[0].Weight != 20 || st.Local.Policy.Exits[1].NodeID != "101" || st.Local.Policy.Exits[1].Order != 2 {
		t.Fatalf("切换后 exits 顺序异常: %+v", st.Local.Policy.Exits)
	}
}

func TestAccelerationDeviceSelectRejectsUnauthorizedUnselectableAndBlocked(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	writeAccelTestCredential(t, home, "100|validtoken1234567890")

	mkServer := func(cloudBody string) (*Server, *domain.ProxyIntentState, *int) {
		s := NewServer(Config{ProxyConfDir: t.TempDir()})
		st := &domain.ProxyIntentState{
			Desktop: &domain.DesktopAccelerationConfig{Enabled: true, DNSEnabled: true},
			Local: &domain.StampedProxyPolicy{
				Source: domain.ProxySourceLocal,
				Policy: domain.ProxyPolicy{
					Enabled: true,
					Role:    domain.ProxyRoleClient,
					Exits:   []domain.ProxyExit{{NodeID: "101", Enabled: true, Weight: 10, Order: 1}},
				},
			},
		}
		s.ProxyLoad = func(string) (*domain.ProxyIntentState, error) { return st, nil }
		s.ProxySave = func(_ string, next *domain.ProxyIntentState) error { st = next; return nil }
		opsHits := 0
		s.Ops = func(argv []string) (any, error) {
			if len(argv) >= 2 && argv[0] == "proxy" {
				opsHits++
			}
			return map[string]any{"stdout": "{}"}, nil
		}
		s.Relay = func(_ context.Context, _, _ string, _ []byte) ([]byte, int, error) {
			return []byte(cloudBody), http.StatusOK, nil
		}
		return s, st, &opsHits
	}

	// 1) 目标 node_id 不在权威列表中 -> 403，禁止写入 Exits 或触发 applyDesktopHook
	s1, st1, ops1 := mkServer(`{"success":true,"data":{"capability":{"effective_enabled":true},"devices":[{"node_id":"202","selectable":true}]}}`)
	rr := httptest.NewRecorder()
	s1.mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/v1/acceleration/device", bytes.NewBufferString(`{"node_id":"999"}`)))
	if rr.Code != http.StatusForbidden || st1.Local.Policy.Exits[0].NodeID != "101" || *ops1 != 0 {
		t.Fatalf("未知设备应 403 且不改配置: code=%d exits=%+v ops=%d body=%s", rr.Code, st1.Local.Policy.Exits, *ops1, rr.Body.String())
	}

	// 2) 目标 node_id selectable=false -> 403，禁止写入
	s2, st2, ops2 := mkServer(`{"success":true,"data":{"capability":{"effective_enabled":true},"devices":[{"node_id":"303","selectable":false,"unavailable_reason":"设备当前离线"}]}}`)
	rr = httptest.NewRecorder()
	s2.mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/v1/acceleration/device", bytes.NewBufferString(`{"node_id":"303"}`)))
	if rr.Code != http.StatusForbidden || st2.Local.Policy.Exits[0].NodeID != "101" || *ops2 != 0 {
		t.Fatalf("不可选设备应 403 且不改配置: code=%d exits=%+v ops=%d body=%s", rr.Code, st2.Local.Policy.Exits, *ops2, rr.Body.String())
	}

	s4, st4, ops4 := mkServer(`{"success":true,"data":{"capability":{"effective_enabled":true},"devices":[{"node_id":"303","selectable":true,"bound":false,"unavailable_reason":"设备尚未绑定"}]}}`)
	rr = httptest.NewRecorder()
	s4.mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/v1/acceleration/device", bytes.NewBufferString(`{"node_id":"303"}`)))
	if rr.Code != http.StatusForbidden || st4.Local.Policy.Exits[0].NodeID != "101" || *ops4 != 0 {
		t.Fatalf("未绑定设备应 403 且不改配置: code=%d exits=%+v ops=%d body=%s", rr.Code, st4.Local.Policy.Exits, *ops4, rr.Body.String())
	}

	// Cloud changes after the picker opens must also block a managed multi-exit write.
	managed, before, ops := mkServer(`{"success":true,"data":{"capability":{"effective_enabled":true},"devices":[{"node_id":"202","selectable":true}]}}`)
	rr = httptest.NewRecorder()
	managed.mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/v1/plugin/proxy", bytes.NewBufferString(`{"acceleration_consumer_node_id":"100","policy":{"enabled":true,"role":"client","exits":[{"node_id":"202","enabled":true},{"node_id":"303","enabled":true}]}}`)))
	if rr.Code != http.StatusForbidden || before.Local.Policy.Exits[0].NodeID != "101" || *ops != 0 {
		t.Fatalf("managed write after revoke: %d %s", rr.Code, rr.Body.String())
	}

	// 3) capability.effective_enabled=false -> 403，禁止写入
	s3, st3, ops3 := mkServer(`{"success":true,"data":{"capability":{"effective_enabled":false,"blocked_reason":"网络区已关闭 AI 加速"},"devices":[{"node_id":"202","selectable":true}]}}`)
	rr = httptest.NewRecorder()
	s3.mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/v1/acceleration/device", bytes.NewBufferString(`{"node_id":"202"}`)))
	if rr.Code != http.StatusForbidden || st3.Local.Policy.Exits[0].NodeID != "101" || *ops3 != 0 {
		t.Fatalf("能力关闭应 403 且不改配置: code=%d exits=%+v ops=%d body=%s", rr.Code, st3.Local.Policy.Exits, *ops3, rr.Body.String())
	}
}

func TestAccelerationInstallAndApplyEnforceLoginAndCapabilityGate(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)

	s := NewServer(Config{ProxyConfDir: t.TempDir()})
	st := &domain.ProxyIntentState{
		Desktop: &domain.DesktopAccelerationConfig{Enabled: true, DNSEnabled: true},
	}
	s.ProxyLoad = func(string) (*domain.ProxyIntentState, error) { return st, nil }
	s.Ops = func(argv []string) (any, error) { return map[string]any{"stdout": "state=running"}, nil }

	// 1) 未登录：install 返回 401，apply(enabled=true) 返回 401
	rr := httptest.NewRecorder()
	s.mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/v1/acceleration/install", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("未登录 install 应 401，实际 %d: %s", rr.Code, rr.Body.String())
	}
	rr = httptest.NewRecorder()
	s.mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/v1/acceleration/apply", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("未登录 apply(enabled=true) 应 401，实际 %d: %s", rr.Code, rr.Body.String())
	}

	// 2) 未登录但停止/关闭（enabled=false）：apply 必须放行（200）
	st.Desktop.Enabled = false
	st.Desktop.DNSEnabled = false
	rr = httptest.NewRecorder()
	s.mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/v1/acceleration/apply", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("未登录停止加速应 200，实际 %d: %s", rr.Code, rr.Body.String())
	}

	// 3) 已登录但能力门控关闭：install 与 apply(enabled=true) 均返回 403
	writeAccelTestCredential(t, home, "100|validtoken1234567890")
	s.Relay = func(_ context.Context, _, _ string, _ []byte) ([]byte, int, error) {
		return []byte(`{"success":true,"data":{"capability":{"effective_enabled":false,"blocked_reason":"租户未开启 AI 加速"},"devices":[]}}`), http.StatusOK, nil
	}
	st.Desktop.Enabled = true
	st.Desktop.DNSEnabled = true
	rr = httptest.NewRecorder()
	s.mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/v1/acceleration/install", nil))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("能力关闭 install 应 403，实际 %d: %s", rr.Code, rr.Body.String())
	}
	rr = httptest.NewRecorder()
	s.mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/v1/acceleration/apply", nil))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("能力关闭 apply(enabled=true) 应 403，实际 %d: %s", rr.Code, rr.Body.String())
	}
}

func TestDeviceReadBurstAndSessionIsolation(t *testing.T) {
	s := NewServer(Config{ProxyConfDir: t.TempDir()})
	var hits atomic.Int32
	s.Relay = func(context.Context, string, string, []byte) ([]byte, int, error) {
		hits.Add(1)
		return []byte(`{"success":true}`), 200, nil
	}
	cred := &mcpCredential{Token: "session1"}
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body, code, e := s.readAccelerationDevices(context.Background(), cred, "path", make(http.Header))
			if code != 200 || string(body) != `{"success":true}` || e != nil {
				t.Errorf("read: %d %v", code, e)
			}
		}()
	}
	wg.Wait()
	if hits.Load() != 1 {
		t.Fatalf("100 reads made %d requests", hits.Load())
	}
	s.readAccelerationDevices(context.Background(), cred, "other", make(http.Header))
	s.readAccelerationDevices(context.Background(), cred, "path", make(http.Header))
	if hits.Load() != 2 {
		t.Fatalf("query isolation: %d", hits.Load())
	}
	cred.Token = t.Name()
	s.readAccelerationDevices(context.Background(), cred, "path", make(http.Header))
	if hits.Load() != 3 {
		t.Fatal("stale session")
	}
	if _, _, _, err := s.fetchAuthoritativeAcceleration(context.Background(), cred, "123", "1"); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 4 {
		t.Fatal("write gate reused display cache")
	}
}

func TestDeviceReadRateLimitAcrossQueries(t *testing.T) {
	s := NewServer(Config{ProxyConfDir: t.TempDir()})
	hits := 0
	s.Relay = func(context.Context, string, string, []byte) ([]byte, int, error) {
		hits++
		return nil, 429, nil
	}
	cred := &mcpCredential{Token: "session1"}
	for _, path := range []string{"a", "b", "a"} {
		h := make(http.Header)
		_, code, e := s.readAccelerationDevices(context.Background(), cred, path, h)
		if e != nil || code != 429 || h.Get("Retry-After") != "60" {
			t.Fatalf("%v %d %v", h, code, e)
		}
	}
	if hits != 1 {
		t.Fatalf("429 retried: %d", hits)
	}
}
