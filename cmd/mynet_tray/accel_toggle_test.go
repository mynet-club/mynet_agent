package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// accelStub 按 **localapi 的真实方法约束** 回放加速 API：
// /api/v1/acceleration 只收 GET|PUT（POST 405），install/apply 只收 POST。
// 旧托盘用 POST 保存配置，405 被当成功吞掉 ⇒「启动加速没用」，本文件是回归锁。
type accelStub struct {
	statusBody string
	// configCode 覆盖 PUT /api/v1/acceleration 的响应码（0 = 200）。
	configCode int
	// configFail 时 PUT 返回 200 + success:false（业务失败信封）。
	configFail bool
	applyCode  int
	applyFail  bool
	installErr bool

	configMethod string
	configBody   string
	applyHits    int
	installHits  int
}

func (s *accelStub) serve(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/acceleration/status":
			_, _ = io.WriteString(w, s.statusBody)
		case "/api/v1/acceleration/install":
			s.installHits++
			if s.installErr {
				w.WriteHeader(http.StatusBadGateway)
				_, _ = io.WriteString(w, `{"success":false,"message":"PC_RUNTIME_UNAVAILABLE"}`)
				return
			}
			_, _ = io.WriteString(w, `{"success":true,"data":{"runtime":"pc"}}`)
		case "/api/v1/acceleration":
			// 真实 handleAcceleration：POST 直接 405（acceleration_api.go「GET|PUT only」）。
			if r.Method != http.MethodPut {
				w.WriteHeader(http.StatusMethodNotAllowed)
				_, _ = io.WriteString(w, `{"success":false,"message":"GET|PUT only"}`)
				return
			}
			s.configMethod = r.Method
			raw, _ := io.ReadAll(r.Body)
			s.configBody = string(raw)
			if s.configFail {
				_, _ = io.WriteString(w, `{"success":false,"message":"桌面加速尚未配置"}`)
				return
			}
			code := s.configCode
			if code == 0 {
				code = http.StatusOK
			}
			w.WriteHeader(code)
			_, _ = io.WriteString(w, `{"success":true,"data":{}}`)
		case "/api/v1/acceleration/apply":
			s.applyHits++
			code := s.applyCode
			if code == 0 {
				code = http.StatusOK
			}
			w.WriteHeader(code)
			if s.applyFail {
				_, _ = io.WriteString(w, `{"success":false,"reason_code":"DNS_HOOK_APPLY_FAILED","message":"dns-hook start 失败"}`)
				return
			}
			_, _ = io.WriteString(w, `{"success":true,"data":{}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"success":false,"message":"unexpected path"}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// accelStatusFixture 覆盖 toggleAccel 解析所需字段：cloud_logged_in / config.enabled / runtime.active。
func accelStatusFixture(enabled, active bool) string {
	return accelStatusFixtureWithAuth(enabled, active, true)
}

func accelStatusFixtureWithAuth(enabled, active, loggedIn bool) string {
	b, _ := json.Marshal(map[string]any{
		"success": true,
		"data": map[string]any{
			"cloud_logged_in": loggedIn,
			"config": map[string]any{
				"enabled":        enabled,
				"dns_enabled":    false,
				"dns_sources":    []string{"custom", "tenant", "peer", "clean_public"},
				"custom_dns":     []string{},
				"custom_domains": []string{},
			},
			"runtime": map[string]any{"active": active, "state": "disabled"},
		},
	})
	return string(b)
}

func noticeText(t *testing.T, a *App) string {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.noticeText
}

// TestToggleAccelSavesConfigWithPUT 锁「配置保存走 PUT」——
// /api/v1/acceleration 只收 GET|PUT，POST 405 曾被当成功吞掉（托盘启动加速没用）。
func TestToggleAccelSavesConfigWithPUT(t *testing.T) {
	isolateUserConfig(t)
	stub := &accelStub{statusBody: accelStatusFixture(false, false)}
	srv := stub.serve(t)
	a, _ := testApp(t, strings.TrimPrefix(srv.URL, "http://"), &fakeProber{})

	a.toggleAccel()

	if stub.configMethod != http.MethodPut {
		t.Fatalf("配置保存方法 = %q，必须 PUT（POST 会被 405 拒）", stub.configMethod)
	}
	var cfg struct {
		Enabled    bool `json:"enabled"`
		DNSEnabled bool `json:"dns_enabled"`
	}
	if err := json.Unmarshal([]byte(stub.configBody), &cfg); err != nil {
		t.Fatalf("配置 body 不是 JSON: %v (%s)", err, stub.configBody)
	}
	if !cfg.Enabled || !cfg.DNSEnabled {
		t.Errorf("开启加速应写 enabled=true 且 dns_enabled=true，实际 %s", stub.configBody)
	}
	if stub.installHits != 1 {
		t.Errorf("开启加速应先 install（PC runtime），实际 %d 次", stub.installHits)
	}
	if stub.applyHits != 1 {
		t.Errorf("保存后应 apply 一次，实际 %d 次", stub.applyHits)
	}
	if got := noticeText(t, a); !strings.Contains(got, "加速设置已更新") {
		t.Errorf("全流程成功应提示「加速设置已更新」，实际 %q", got)
	}
}

// TestToggleAccelReportsConfigSaveFailure 错误可见性：
// 保存被拒时必须提示失败，不得再报「已更新」。
func TestToggleAccelReportsConfigSaveFailure(t *testing.T) {
	isolateUserConfig(t)
	stub := &accelStub{statusBody: accelStatusFixture(false, false), configFail: true}
	srv := stub.serve(t)
	a, _ := testApp(t, strings.TrimPrefix(srv.URL, "http://"), &fakeProber{})

	a.toggleAccel()

	got := noticeText(t, a)
	if !strings.Contains(got, "保存加速设置失败") {
		t.Errorf("保存失败必须可见，实际提示 %q", got)
	}
	if strings.Contains(got, "加速设置已更新") {
		t.Errorf("保存失败却提示已更新: %q", got)
	}
	if stub.applyHits != 0 {
		t.Errorf("保存失败后不得再 apply，实际 %d 次", stub.applyHits)
	}
}

// TestToggleAccelReportsApplyFailure apply 失败要带上「开启/关闭失败」，不能吞。
func TestToggleAccelReportsApplyFailure(t *testing.T) {
	isolateUserConfig(t)
	stub := &accelStub{statusBody: accelStatusFixture(false, false), applyFail: true}
	srv := stub.serve(t)
	a, _ := testApp(t, strings.TrimPrefix(srv.URL, "http://"), &fakeProber{})

	a.toggleAccel()

	got := noticeText(t, a)
	if !strings.Contains(got, "加速开启失败") {
		t.Errorf("apply 失败必须提示「加速开启失败」，实际 %q", got)
	}
	if strings.Contains(got, "加速设置已更新") {
		t.Errorf("apply 失败却提示已更新: %q", got)
	}
}

// TestToggleAccelReportsInstallFailure install 失败即止，不得继续保存。
func TestToggleAccelReportsInstallFailure(t *testing.T) {
	isolateUserConfig(t)
	stub := &accelStub{statusBody: accelStatusFixture(false, false), installErr: true}
	srv := stub.serve(t)
	a, _ := testApp(t, strings.TrimPrefix(srv.URL, "http://"), &fakeProber{})

	a.toggleAccel()

	got := noticeText(t, a)
	if !strings.Contains(got, "安装本机加速失败") {
		t.Errorf("install 失败必须可见，实际提示 %q", got)
	}
	if stub.configMethod != "" {
		t.Errorf("install 失败后不得保存配置，实际 %s %s", stub.configMethod, stub.configBody)
	}
}

// TestToggleAccelStopKeepsIntentOff 关闭路径写 enabled=false（不残留开启意图）。
func TestToggleAccelStopKeepsIntentOff(t *testing.T) {
	isolateUserConfig(t)
	stub := &accelStub{statusBody: accelStatusFixture(true, true)}
	srv := stub.serve(t)
	a, _ := testApp(t, strings.TrimPrefix(srv.URL, "http://"), &fakeProber{})

	a.toggleAccel()

	var cfg struct {
		Enabled    bool `json:"enabled"`
		DNSEnabled bool `json:"dns_enabled"`
	}
	if err := json.Unmarshal([]byte(stub.configBody), &cfg); err != nil {
		t.Fatalf("配置 body 不是 JSON: %v (%s)", err, stub.configBody)
	}
	if cfg.Enabled || cfg.DNSEnabled {
		t.Errorf("关闭加速应写 enabled=false 且 dns_enabled=false，实际 %s", stub.configBody)
	}
	if stub.installHits != 0 {
		t.Errorf("关闭路径不该 install，实际 %d 次", stub.installHits)
	}
	if stub.applyHits != 1 {
		t.Errorf("关闭也应 apply 一次，实际 %d 次", stub.applyHits)
	}
}

// TestToggleAccelReportsStopApplyFailure 关闭路径 apply 失败应提示「加速关闭失败」。
func TestToggleAccelReportsStopApplyFailure(t *testing.T) {
	isolateUserConfig(t)
	stub := &accelStub{statusBody: accelStatusFixture(true, true), applyFail: true}
	srv := stub.serve(t)
	a, _ := testApp(t, strings.TrimPrefix(srv.URL, "http://"), &fakeProber{})

	a.toggleAccel()

	got := noticeText(t, a)
	if !strings.Contains(got, "加速关闭失败") {
		t.Errorf("关闭 apply 失败必须提示「加速关闭失败」，实际 %q", got)
	}
}

// TestToggleAccelBlockedWhenNotLoggedIn 未登录云端账号时，禁止开启 AI 加速（fail-closed）。
func TestToggleAccelBlockedWhenNotLoggedIn(t *testing.T) {
	isolateUserConfig(t)
	stub := &accelStub{statusBody: accelStatusFixtureWithAuth(false, false, false)}
	srv := stub.serve(t)
	a, _ := testApp(t, strings.TrimPrefix(srv.URL, "http://"), &fakeProber{})

	a.toggleAccel()

	got := noticeText(t, a)
	if !strings.Contains(got, "请先登录云端账号") {
		t.Fatalf("未登录开启应明确提示先登录，实际 %q", got)
	}
	if stub.installHits != 0 || stub.configMethod != "" || stub.applyHits != 0 {
		t.Fatalf("未登录开启不得调用 install/put/apply: install=%d method=%q apply=%d", stub.installHits, stub.configMethod, stub.applyHits)
	}
}

// TestToggleAccelAllowsStopWhenNotLoggedIn 未登录云端账号时，若 AI 加速已运行仍允许关闭。
func TestToggleAccelAllowsStopWhenNotLoggedIn(t *testing.T) {
	isolateUserConfig(t)
	stub := &accelStub{statusBody: accelStatusFixtureWithAuth(true, true, false)}
	srv := stub.serve(t)
	a, _ := testApp(t, strings.TrimPrefix(srv.URL, "http://"), &fakeProber{})

	a.toggleAccel()

	if stub.configMethod != http.MethodPut || stub.applyHits != 1 {
		t.Fatalf("关闭路径应放行: method=%q apply=%d", stub.configMethod, stub.applyHits)
	}
}

func TestFormatTrayAccelDeviceLabel(t *testing.T) {
	own := trayAccelDevice{NodeID: "1", NodeName: "家庭网关", AccessSource: "personal", AccessSourceLabel: "我的设备", Online: true, Selectable: true}
	if got := formatTrayAccelDeviceLabel(own, "1"); got != "✓ 家庭网关（我的设备）" {
		t.Fatalf("own active label=%q", got)
	}
	friend := trayAccelDevice{NodeID: "2", NodeName: "办公路由", AccessSource: "friend", AccessSourceLabel: "好友共享", OwnerName: "小明", Online: true, Selectable: true}
	if got := formatTrayAccelDeviceLabel(friend, "1"); got != "小明 · 办公路由（好友共享）" {
		t.Fatalf("friend label=%q", got)
	}
	offline := trayAccelDevice{NodeID: "3", NodeName: "备用节点", AccessSource: "tenant", AccessSourceLabel: "网络区提供", Online: false, Selectable: false, UnavailableReason: "设备当前离线"}
	if got := formatTrayAccelDeviceLabel(offline, "1"); got != "备用节点（网络区提供） · 设备当前离线" {
		t.Fatalf("offline label=%q", got)
	}
}

func TestTrayExitFailoverAndBlackout(t *testing.T) {
	probe := `{"node_id":"502","monitoring":true,"reachable":true}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/acceleration/status" {
			_, _ = io.WriteString(w, `{"success":true,"data":{"config":{"enabled":true},"runtime":{"active":true,"state":"running","exit_probe":`+probe+`}}}`)
		}
	}))
	defer srv.Close()
	a, _ := testApp(t, strings.TrimPrefix(srv.URL, "http://"), &fakeProber{})
	a.syncAccelMenu()
	if a.accelActiveExitID != "502" {
		t.Fatal("backup was not selected")
	}
	probe = `{"node_id":"501","monitoring":true,"reachable":false}`
	a.syncAccelMenu()
	if a.accelActiveExitID != "" {
		t.Fatal("unreachable primary was marked active")
	}
}

func TestSyncAccelMenuAndQuickSwitchAuthoritativeDevices(t *testing.T) {
	isolateUserConfig(t)
	var switchedNodeID string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/acceleration/status":
			_, _ = io.WriteString(w, `{"success":true,"data":{"cloud_logged_in":true,"active_exit_node_id":"501","config":{"enabled":true},"runtime":{"active":true,"state":"running","domains":12}}}`)
		case "/api/v1/acceleration/devices":
			_, _ = io.WriteString(w, `{"success":true,"data":{"capability":{"effective_enabled":true},"devices":[{"node_id":"501","node_name":"家庭网关","access_source":"personal","access_source_label":"我的设备","online":true,"selectable":true},{"node_id":"502","node_name":"办公室","access_source":"friend","access_source_label":"好友共享","owner_name":"小明","online":true,"selectable":true},{"node_id":"503","node_name":"离线网关","access_source":"personal","access_source_label":"我的设备","online":false,"selectable":false,"unavailable_reason":"设备当前离线"}]}}`)
		case "/api/v1/acceleration/device":
			var req struct {
				NodeID string `json:"node_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			switchedNodeID = req.NodeID
			_, _ = io.WriteString(w, `{"success":true,"data":{"node_id":"`+req.NodeID+`"}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	a, _ := testApp(t, strings.TrimPrefix(srv.URL, "http://"), &fakeProber{})
	a.syncAccelMenu()

	a.mu.Lock()
	gotLen := len(a.accelDevices)
	gotActive := a.accelActiveExitID
	a.mu.Unlock()
	if gotLen != 3 || gotActive != "501" {
		t.Fatalf("syncAccelMenu devices=%d active=%q", gotLen, gotActive)
	}

	// 不可选设备（离线）直接拦截并展示原因
	a.selectAccelDevice(2)
	if switchedNodeID != "" {
		t.Fatalf("不可选设备不应发起切换，实际 %q", switchedNodeID)
	}
	if got := noticeText(t, a); !strings.Contains(got, "设备当前离线") {
		t.Fatalf("不可选设备应提示原因，实际 %q", got)
	}

	// 可选好友设备发起快速切换
	a.selectAccelDevice(1)
	if switchedNodeID != "502" {
		t.Fatalf("应切换至 502，实际 %q", switchedNodeID)
	}
	if got := noticeText(t, a); !strings.Contains(got, "已切换加速设备：办公室") {
		t.Fatalf("切换成功应提示，实际 %q", got)
	}
}

// TestSyncAccelMenuFailClosedOnNon200AndError 非 200 / !success / 网络异常时必须 fail-closed，
// 置空设备列表、设置 accelCapabilityBlocked，且 toggleAccel 禁止开启（已运行仍允许关闭）。
func TestSyncAccelMenuFailClosedOnNon200AndError(t *testing.T) {
	isolateUserConfig(t)
	for _, tc := range []struct {
		name      string
		devStatus int
		devBody   string
	}{
		{name: "http_500", devStatus: http.StatusInternalServerError, devBody: `{"success":false,"message":"boom"}`},
		{name: "success_false", devStatus: http.StatusOK, devBody: `{"success":false,"message":"租户未开通 AI 加速"}`},
		{name: "bad_json", devStatus: http.StatusOK, devBody: `not-json`},
		{name: "capability_disabled", devStatus: http.StatusOK, devBody: `{"success":true,"data":{"capability":{"effective_enabled":false,"blocked_reason":"管理员已关闭 AI 加速"},"devices":[]}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var putHits, applyHits int
			statusBody := accelStatusFixtureWithAuth(false, false, true)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/api/v1/acceleration/status":
					_, _ = io.WriteString(w, statusBody)
				case "/api/v1/acceleration/devices":
					w.WriteHeader(tc.devStatus)
					_, _ = io.WriteString(w, tc.devBody)
				case "/api/v1/acceleration":
					putHits++
					_, _ = io.WriteString(w, `{"success":true,"data":{}}`)
				case "/api/v1/acceleration/apply":
					applyHits++
					_, _ = io.WriteString(w, `{"success":true,"data":{}}`)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(srv.Close)

			a, _ := testApp(t, strings.TrimPrefix(srv.URL, "http://"), &fakeProber{})
			a.syncAccelMenu()

			a.mu.Lock()
			blocked := a.accelCapabilityBlocked
			devCount := len(a.accelDevices)
			a.mu.Unlock()
			if blocked == "" {
				t.Fatalf("%s: 异常/阻断时必须设置 accelCapabilityBlocked（fail-closed）", tc.name)
			}
			if devCount != 0 {
				t.Fatalf("%s: 异常/阻断时不得保留设备列表，实际 %d", tc.name, devCount)
			}

			// 开启应被阻断
			a.toggleAccel()
			if putHits != 0 || applyHits != 0 {
				t.Fatalf("%s: 阻断态开启不得调用 put/apply: put=%d apply=%d", tc.name, putHits, applyHits)
			}
			if got := noticeText(t, a); got == "" {
				t.Fatalf("%s: 阻断态开启应提示原因", tc.name)
			}

			// 已运行时仍允许关闭
			statusBody = accelStatusFixtureWithAuth(true, true, true)
			a.toggleAccel()
			if putHits != 1 || applyHits != 1 {
				t.Fatalf("%s: 阻断态下关闭已运行加速应放行: put=%d apply=%d", tc.name, putHits, applyHits)
			}
		})
	}
}

func TestTrayDeviceDirectoryBurst(t *testing.T) {
	var hits, status atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/acceleration/status":
			session := "first"
			if status.Add(1) > 25 {
				session = "second"
			}
			_, _ = io.WriteString(w, `{"success":true,"data":{"cloud_logged_in":true,"cloud_session_revision":"`+session+`"}}`)
		case "/api/v1/acceleration/devices":
			hits.Add(1)
			_, _ = io.WriteString(w, `{"success":true,"data":{"capability":{"effective_enabled":true}}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	a, _ := testApp(t, strings.TrimPrefix(srv.URL, "http://"), &fakeProber{})
	for i := 0; i < 50; i++ {
		a.syncAccelMenu()
	}
	if hits.Load() != 2 || status.Load() != 50 {
		t.Fatalf("status %d devices %d", status.Load(), hits.Load())
	}
}
