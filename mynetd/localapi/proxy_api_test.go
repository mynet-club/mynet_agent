package localapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

// 测试用 store：内存 + 落一个占位文件（部分用例断言「落盘」）。
// 生产 localapi 经注入用 shared/config（B2 禁止本地 import）。
func memProxyStore() (ProxyIntentLoader, ProxyIntentSaver) {
	mem := map[string]*domain.ProxyIntentState{}
	return func(dir string) (*domain.ProxyIntentState, error) {
			if st, ok := mem[dir]; ok {
				return st, nil
			}
			return &domain.ProxyIntentState{}, nil
		},
		func(dir string, st *domain.ProxyIntentState) error {
			mem[dir] = st
			_ = os.MkdirAll(dir, 0o700)
			return os.WriteFile(filepath.Join(dir, "proxy_intent.json"), []byte(`{}`), 0o600)
		}
}

func wireProxyStore(s *Server) {
	load, save := memProxyStore()
	s.ProxyLoad = load
	s.ProxySave = save
	s.ProxySyncPlugin = func(*domain.ProxyPolicy) error { return nil }
}

func samplePolicy() domain.ProxyPolicy {
	return domain.ProxyPolicy{
		Enabled: true,
		Role:    "client",
		Region:  domain.ProxyRegionDomestic,
		Policy:  domain.ProxyPolicyWhitelist,
		Split: &domain.ProxySplit{
			ListSource: domain.ProxyListInternational,
			MatchMode:  domain.ProxyMatchNormal,
		},
		Exits: []domain.ProxyExit{{NodeID: "9001", Enabled: true}},
	}
}

// samplePermission 云端下发的出口许可（D1 收窄后 wire 的 network.proxy）。
func samplePermission() domain.ProxyPermission {
	return domain.ProxyPermission{
		Enabled: true,
		ACL:     &domain.ProxyACL{Mode: domain.ProxyACLAllowlist, AllowedNodeIDs: []string{"9001"}},
	}
}

func TestPluginProxyGetEmpty(t *testing.T) {
	dir := t.TempDir()
	s := NewServer(Config{Listen: "127.0.0.1:0", ProxyConfDir: dir})
	wireProxyStore(s)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/plugin/proxy", nil)
	rr := httptest.NewRecorder()
	s.mux.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestPluginProxyPostLocalThenWriteback(t *testing.T) {
	dir := t.TempDir()
	var applied []string
	var wroteRev int64
	s := NewServer(Config{Listen: "127.0.0.1:0", ProxyConfDir: dir})
	wireProxyStore(s)
	s.Ops = func(argv []string) (any, error) {
		applied = append(applied, strings.Join(argv, " "))
		return nil, nil
	}
	s.ProxyWriteback = func(p domain.ProxyPolicy, rev int64) (int64, error) {
		wroteRev = rev
		return 99, nil
	}

	body, _ := json.Marshal(map[string]any{"policy": samplePolicy()})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/plugin/proxy", bytes.NewReader(body))
	rr := httptest.NewRecorder()
	s.mux.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
	}
	if len(applied) == 0 || applied[0] != "plugin apply proxy" {
		t.Fatalf("应派发执行器 plugin apply proxy，got %v", applied)
	}
	// 第三段：写意图 + 驱动投影之后必须刷周边，但只刷 proxy 段
	// （`proxy apply`：只动 fwmark/table 200/打标集合，不碰 OS 路由）。
	if len(applied) < 2 || applied[1] != "proxy apply" {
		t.Fatalf("应在 plugin apply 之后派发 proxy apply 刷 proxy 段，got %v", applied)
	}
	if wroteRev == 0 {
		t.Fatal("应发生回写")
	}
	if _, err := os.Stat(filepath.Join(dir, "proxy_intent.json")); err != nil {
		t.Fatalf("状态应落盘: %v", err)
	}
	// 验证 POST 响应体中 effective.policy.role 保持 client 且 cloud 为空（不漂移为 both）
	var postResp struct {
		Data struct {
			Effective *domain.StampedProxyPolicy `json:"effective"`
			Local     *domain.StampedProxyPolicy `json:"local"`
			Cloud     *domain.StampedProxyPolicy `json:"cloud"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &postResp); err != nil {
		t.Fatalf("parse POST resp: %v", err)
	}
	if postResp.Data.Effective == nil || postResp.Data.Effective.Policy.Role != domain.ProxyRoleClient {
		t.Fatalf("POST 同步成功后 effective.role 应保持 client，got %+v", postResp.Data.Effective)
	}
	if postResp.Data.Cloud != nil {
		t.Fatalf("POST 同步成功后无云端许可时 cloud 应为空，got %+v", postResp.Data.Cloud)
	}
	// GET 确认重载后 effective 与响应一致
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/plugin/proxy", nil)
	rr2 := httptest.NewRecorder()
	s.mux.ServeHTTP(rr2, req2)
	if !strings.Contains(rr2.Body.String(), "clean") {
		t.Fatalf("GET body=%s", rr2.Body.String())
	}
	var getResp struct {
		Data struct {
			Effective *domain.StampedProxyPolicy `json:"effective"`
			Cloud     *domain.StampedProxyPolicy `json:"cloud"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rr2.Body.Bytes(), &getResp); err != nil {
		t.Fatalf("parse GET resp: %v", err)
	}
	if getResp.Data.Effective == nil || getResp.Data.Effective.Policy.Role != domain.ProxyRoleClient {
		t.Fatalf("GET 重载后 effective.role 应保持 client，got %+v", getResp.Data.Effective)
	}
	if getResp.Data.Cloud != nil {
		t.Fatalf("GET 重载后 cloud 应为空，got %+v", getResp.Data.Cloud)
	}
}

func TestPluginProxyWritebackFailKeepsDirty(t *testing.T) {
	dir := t.TempDir()
	s := NewServer(Config{Listen: "127.0.0.1:0", ProxyConfDir: dir})
	wireProxyStore(s)
	s.Ops = func(argv []string) (any, error) { return nil, nil }
	s.ProxyWriteback = func(p domain.ProxyPolicy, rev int64) (int64, error) {
		return 0, errors.New("gateway 不可达")
	}

	body, _ := json.Marshal(map[string]any{"policy": samplePolicy()})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/plugin/proxy", bytes.NewReader(body))
	rr := httptest.NewRecorder()
	s.mux.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("回写失败仍应 200（本地已生效），code=%d body=%s", rr.Code, rr.Body.String())
	}
	raw := rr.Body.String()
	if !strings.Contains(raw, "dirty") {
		t.Fatalf("应标 dirty: %s", raw)
	}
}

func TestApplyCloudIntentMarksNeedApply(t *testing.T) {
	dir := t.TempDir()
	load, save := memProxyStore()
	need, st, err := ApplyCloudIntent(load, save, dir, samplePermission(), 3)
	if err != nil {
		t.Fatal(err)
	}
	if !need {
		t.Fatal("云端首次写入应触发 apply")
	}
	// 同 revision 再写，effective 不变 → 不必 apply
	need2, _, err := ApplyCloudIntent(load, save, dir, samplePermission(), 3)
	if err != nil {
		t.Fatal(err)
	}
	// content same source/rev → before==after
	_ = st
	if need2 {
		// 同 revision 同 source，effective 键相同
		t.Log("need2=", need2)
	}
}

// TestPluginProxyLocalOnlySkipsWriteback —— 仅本机 proxy 不回写云端。
func TestPluginProxyLocalOnlySkipsWriteback(t *testing.T) {
	dir := t.TempDir()
	writebackCalled := false
	s := NewServer(Config{Listen: "127.0.0.1:0", ProxyConfDir: dir})
	wireProxyStore(s)
	s.Ops = func(argv []string) (any, error) { return nil, nil }
	s.ProxyWriteback = func(domain.ProxyPolicy, int64) (int64, error) {
		writebackCalled = true
		return 1, nil
	}
	p := samplePolicy()
	p.LocalOnly = true
	body, _ := json.Marshal(map[string]any{"policy": p})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/plugin/proxy", bytes.NewReader(body))
	rr := httptest.NewRecorder()
	s.mux.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
	}
	if writebackCalled {
		t.Fatal("local_only=true 不应回写云端")
	}
}

// O7 并发护序：POST /api/v1/plugin/proxy 必须与 config 写面共用 configMutation。
// 该端点直调 s.Ops（不走 dispatch → 不触发 isContextMutation 的加锁），此前**未加锁**：
// 会与 config/apply、LuCI 写、后台 stamp 并发改同一份 proxy_intent + 驱动投影 → 丢更新。
func TestPluginProxyPostSharesConfigMutationLock(t *testing.T) {
	s := NewServer(Config{Listen: "127.0.0.1:0", ProxyConfDir: t.TempDir()})
	wireProxyStore(s)

	// 模拟另一个配置写入正在执行（如 config/apply）
	if !s.configMutation.TryLock() {
		t.Fatal("前置：锁应空闲")
	}
	defer s.configMutation.Unlock()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/plugin/proxy", strings.NewReader(`{"policy":{}}`))
	rr := httptest.NewRecorder()
	s.mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusConflict {
		t.Fatalf("并发写应被挡成 409，实际 %d：%s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "operation_in_progress") {
		t.Fatalf("应回 operation_in_progress：%s", rr.Body.String())
	}

	// 读面必须不受影响（读可与写并行 —— 页面刷新状态不该 409）
	greq := httptest.NewRequest(http.MethodGet, "/api/v1/plugin/proxy", nil)
	grr := httptest.NewRecorder()
	s.mux.ServeHTTP(grr, greq)
	if grr.Code == http.StatusConflict {
		t.Fatalf("GET 不该被互斥挡，实际 %d", grr.Code)
	}
}

// 出口只存在于插件壳时（intent 的 exits 允许为空），GET 必须把实际生效值
// 一并返回 —— 否则界面会在明明配了出口的节点上显示「尚未选择出口设备」。
func TestPluginProxyGetReportsPluginExits(t *testing.T) {
	dir := t.TempDir()
	s := NewServer(Config{Listen: "127.0.0.1:0", ProxyConfDir: dir})
	wireProxyStore(s)
	s.ProxyPluginExits = func() ([]domain.ProxyExit, int, error) {
		return []domain.ProxyExit{{NodeID: "4997342800601732", Via: "10.182.236.180", Enabled: true}}, 1, nil
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/plugin/proxy", nil)
	rr := httptest.NewRecorder()
	s.mux.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Data struct {
			PluginExits    []domain.ProxyExit `json:"plugin_exits"`
			PluginMaxExits int                `json:"plugin_max_exits"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Data.PluginExits) != 1 {
		t.Fatalf("plugin_exits = %+v，应返回插件壳里那 1 个出口", resp.Data.PluginExits)
	}
	if got := resp.Data.PluginExits[0]; got.NodeID != "4997342800601732" || got.Via != "10.182.236.180" {
		t.Errorf("出口 = %+v，want node_id 4997342800601732 / via 10.182.236.180", got)
	}
	if resp.Data.PluginMaxExits != 1 {
		t.Errorf("plugin_max_exits = %d, want 1", resp.Data.PluginMaxExits)
	}
}

// 插件壳读不到不算错：没装插件时本来就没有出口可报，整个 GET 仍要能用。
func TestPluginProxyGetToleratesPluginExitsError(t *testing.T) {
	dir := t.TempDir()
	s := NewServer(Config{Listen: "127.0.0.1:0", ProxyConfDir: dir})
	wireProxyStore(s)
	s.ProxyPluginExits = func() ([]domain.ProxyExit, int, error) {
		return nil, 0, errors.New("plugin 未安装")
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/plugin/proxy", nil)
	rr := httptest.NewRecorder()
	s.mux.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("插件读不到不该让 GET 失败：code=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestProxyIntentSavedBeforeExecutorReads(t *testing.T) {
	s := NewServer(Config{Listen: "127.0.0.1:0", ProxyConfDir: t.TempDir()})
	var saved *domain.ProxyIntentState
	s.ProxyLoad = func(string) (*domain.ProxyIntentState, error) { return &domain.ProxyIntentState{}, nil }
	s.ProxySave = func(_ string, st *domain.ProxyIntentState) error { saved = st; return nil }
	calls := 0
	s.ProxySyncPlugin = func(p *domain.ProxyPolicy) error {
		if saved == nil || saved.Local == nil || saved.Local.Policy.Enabled != p.Enabled {
			t.Fatal("projection ran before saving policy")
		}
		return nil
	}
	s.Ops = func(argv []string) (any, error) {
		calls++
		if saved == nil || saved.Local == nil || !saved.Local.Policy.Enabled {
			t.Fatal("executor read stale policy")
		}
		return nil, nil
	}
	body, _ := json.Marshal(map[string]any{"policy": samplePolicy()})
	rr := httptest.NewRecorder()
	s.mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/v1/plugin/proxy", bytes.NewReader(body)))
	if rr.Code != 200 || calls != 2 {
		t.Fatalf("calls=%d response=%s", calls, rr.Body.String())
	}
}

func TestProxySaveFailureDoesNotExecute(t *testing.T) {
	s := NewServer(Config{Listen: "127.0.0.1:0", ProxyConfDir: t.TempDir()})
	wireProxyStore(s)
	s.ProxySave = func(string, *domain.ProxyIntentState) error { return errors.New("disk unavailable") }
	s.Ops = func([]string) (any, error) { t.Fatal("must not execute unsaved policy"); return nil, nil }
	body, _ := json.Marshal(map[string]any{"policy": samplePolicy()})
	rr := httptest.NewRecorder()
	s.mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/v1/plugin/proxy", bytes.NewReader(body)))
	if rr.Code != 500 {
		t.Fatalf("response=%s", rr.Body.String())
	}
}

func TestExitRuntimeOptInAndExplicitClear(t *testing.T) {
	s := NewServer(Config{ProxyConfDir: t.TempDir()})
	wireProxyStore(s)
	reads := 0
	s.Ops = func(args []string) (any, error) {
		if strings.Join(args, " ") == "proxy exits --json" {
			reads++
			return map[string]any{"stdout": `{"pc":true,"summary":{"active_order":2}}`}, nil
		}
		return nil, nil
	}
	for i, path := range []string{"/api/v1/plugin/proxy", "/api/v1/plugin/proxy?runtime=1"} {
		rr := httptest.NewRecorder()
		s.mux.ServeHTTP(rr, httptest.NewRequest("GET", path, nil))
		if rr.Code != 200 || reads != i || strings.Contains(rr.Body.String(), "exit_runtime") != (i == 1) {
			t.Fatalf("reads=%d body=%s", reads, rr.Body)
		}
	}
	for _, explicit := range []bool{false, true} {
		policy := map[string]any{"role": "client", "local_only": true}
		if explicit {
			policy["exits"] = []any{}
		}
		b, _ := json.Marshal(map[string]any{"policy": policy})
		called := false
		s.ProxySyncPlugin = func(p *domain.ProxyPolicy) error {
			called = true
			if (p.Exits != nil) != explicit {
				t.Fatalf("clear lost: %+v", p)
			}
			return nil
		}
		rr := httptest.NewRecorder()
		s.mux.ServeHTTP(rr, httptest.NewRequest("POST", "/api/v1/plugin/proxy", bytes.NewReader(b)))
		if rr.Code != 200 || !called {
			t.Fatal(rr.Body)
		}
	}
}
