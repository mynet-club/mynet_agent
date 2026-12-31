package localapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

func wireAllowedCloudAccel(t *testing.T, s *Server) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	writeAccelTestCredential(t, home, "100|validtoken1234567890")
	s.Relay = func(_ context.Context, _ string, _ string, _ []byte) ([]byte, int, error) {
		return []byte(`{"success":true,"data":{"capability":{"effective_enabled":true},"devices":[{"node_id":"501","node_name":"家里网关","selectable":true}]}}`), http.StatusOK, nil
	}
}

func TestDesktopAccelerationPutGetAndApply(t *testing.T) {
	s := NewServer(Config{ProxyConfDir: t.TempDir()})
	wireAllowedCloudAccel(t, s)
	st := &domain.ProxyIntentState{}
	s.ProxyLoad = func(string) (*domain.ProxyIntentState, error) { return st, nil }
	s.ProxySave = func(_ string, next *domain.ProxyIntentState) error { st = next; return nil }
	var commands [][]string
	s.Ops = func(argv []string) (any, error) {
		if len(argv) > 0 && argv[0] == "node-status" {
			return map[string]any{"stdout": "{}"}, nil
		}
		commands = append(commands, argv)
		if len(argv) == 3 && argv[2] == "status" {
			return map[string]any{"stdout": "state=stopped"}, nil
		}
		return map[string]any{"stdout": "state=running"}, nil
	}

	body := bytes.NewBufferString(`{"enabled":true,"dns_enabled":true,"dns_sources":["tenant","clean_public"],"custom_domains":[" Example.COM. ","example.com"]}`)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/acceleration", body)
	rr := httptest.NewRecorder()
	s.mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT status=%d body=%s", rr.Code, rr.Body.String())
	}
	if st.Desktop == nil || len(st.Desktop.CustomDomains) != 1 || st.Desktop.CustomDomains[0] != "example.com" {
		t.Fatalf("desktop config=%+v", st.Desktop)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/acceleration/apply", nil)
	rr = httptest.NewRecorder()
	s.mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || len(commands) != 2 || commands[1][2] != "start" {
		t.Fatalf("apply status=%d commands=%v body=%s", rr.Code, commands, rr.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/acceleration", nil)
	rr = httptest.NewRecorder()
	s.mux.ServeHTTP(rr, req)
	var response struct {
		Success bool                             `json:"success"`
		Data    domain.DesktopAccelerationConfig `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &response); err != nil || !response.Success || response.Data.Enabled != true {
		t.Fatalf("GET status=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestDesktopAccelerationMigratesLegacyLocalPolicy(t *testing.T) {
	s := NewServer(Config{ProxyConfDir: t.TempDir()})
	s.ProxyLoad = func(string) (*domain.ProxyIntentState, error) {
		return &domain.ProxyIntentState{Local: &domain.StampedProxyPolicy{Policy: domain.ProxyPolicy{
			Enabled:     true,
			DomainRules: &domain.ProxyDomainRules{CustomDomains: []string{"Legacy.Example.com"}},
		}}}, nil
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/acceleration", nil)
	rr := httptest.NewRecorder()
	s.mux.ServeHTTP(rr, req)
	var response struct {
		Data domain.DesktopAccelerationConfig `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if !response.Data.Enabled || len(response.Data.CustomDomains) != 1 || response.Data.CustomDomains[0] != "legacy.example.com" {
		t.Fatalf("migration result=%+v", response.Data)
	}
	// dns_enabled 必须跟随 enabled：否则 apply 侧 enabled && dns_enabled 为 false，
	// hook 被停掉，表现为「加速已启用但未生效」。
	if !response.Data.DNSEnabled {
		t.Fatalf("migration dns_enabled=false, want true when enabled=true: %+v", response.Data)
	}
}

func TestDesktopAccelerationApplyIsIdempotent(t *testing.T) {
	s := NewServer(Config{ProxyConfDir: t.TempDir()})
	wireAllowedCloudAccel(t, s)
	s.ProxyLoad = func(string) (*domain.ProxyIntentState, error) {
		return &domain.ProxyIntentState{Desktop: &domain.DesktopAccelerationConfig{Enabled: true}}, nil
	}
	var commands [][]string
	s.Ops = func(argv []string) (any, error) {
		if len(argv) > 0 && argv[0] == "node-status" {
			return map[string]any{"stdout": "{}"}, nil
		}
		commands = append(commands, argv)
		// dns_enabled=false：加速只管路由，不启 hook；若 hook 残留则 stop
		return map[string]any{"stdout": "state=stopped"}, nil
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/acceleration/apply", nil)
	rr := httptest.NewRecorder()
	s.mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || len(commands) != 1 || commands[0][2] != "status" {
		t.Fatalf("status=%d commands=%v body=%s", rr.Code, commands, rr.Body.String())
	}
}

func TestParseDesktopHookStatusWithExitProbe(t *testing.T) {
	got := parseDesktopHookStatus("dns-hook: pid=42 alive=true wanted=true state=running active=true listen_default=127.0.0.1:5353 pins=2 domains=7 routes=3\nexit_probe: node=1001 target=10.182.236.180 driver=gnb method=gnb_map link=direct pc_order=2 monitoring=true reachable=true rtt_ms=1.5 age_ms=200 fails=0\nlast_error=none")
	if got["alive"] != true {
		t.Fatalf("alive=%v", got["alive"])
	}
	probe, ok := got["exit_probe"].(map[string]any)
	if !ok {
		t.Fatalf("缺少 exit_probe: %#v", got)
	}
	if probe["pc_order"] != 2 {
		t.Fatal(probe)
	}
	if probe["node_id"] != "1001" {
		t.Fatalf("node_id=%v", probe["node_id"])
	}
	if probe["target"] != "10.182.236.180" {
		t.Fatalf("target=%v", probe["target"])
	}
	if probe["driver"] != "gnb" || probe["method"] != "gnb_map" || probe["link"] != "direct" {
		t.Fatalf("probe meta=%#v", probe)
	}
	if probe["reachable"] != true {
		t.Fatalf("reachable=%v", probe["reachable"])
	}
	if probe["monitoring"] != true {
		t.Fatalf("monitoring=%v（托盘靠它区分未监测/可达）", probe["monitoring"])
	}
	if probe["rtt_ms"] != 1.5 {
		t.Fatalf("rtt_ms=%v", probe["rtt_ms"])
	}
	if probe["age_ms"] != int64(200) {
		t.Fatalf("age_ms=%v", probe["age_ms"])
	}
}

func TestParseDesktopHookStatusExitProbeUnreachable(t *testing.T) {
	got := parseDesktopHookStatus("dns-hook: pid=1 alive=true wanted=true state=running active=true listen_default=127.0.0.1:53 pins=0 domains=1 routes=1\nexit_probe: node=1001 target=10.0.0.8 driver=gnb method=gnb_map link=offline monitoring=true reachable=false rtt_ms=0 age_ms=-1 fails=3")
	probe := got["exit_probe"].(map[string]any)
	if probe["reachable"] != false {
		t.Fatalf("reachable=%v", probe["reachable"])
	}
	if probe["monitoring"] != true {
		t.Fatalf("monitoring=%v（在监但不可达 ≠ 未监测）", probe["monitoring"])
	}
	if probe["fails"] != 3 {
		t.Fatalf("fails=%v", probe["fails"])
	}
}

func TestParseDesktopHookStatusWithoutExitProbeLine(t *testing.T) {
	got := parseDesktopHookStatus("dns-hook: pid=42 alive=true wanted=true state=running active=true listen_default=127.0.0.1:5353 pins=2 domains=7 routes=3")
	if _, ok := got["exit_probe"]; ok {
		t.Fatalf("无 exit_probe 行时不应编造字段: %#v", got["exit_probe"])
	}
	if got["state"] != "running" || got["pid"] != 42 || got["domains"] != 7 || got["active"] != true {
		t.Fatalf("parsed status=%v", got)
	}
}

func TestParseDesktopHookStatusUnknown(t *testing.T) {
	got := parseDesktopHookStatus("dns-hook unavailable")
	if got["state"] != "unknown" {
		t.Fatalf("parsed status=%v", got)
	}
}

func TestDesktopAccelerationInstallSelectsPCRuntime(t *testing.T) {
	s := NewServer(Config{ProxyConfDir: t.TempDir()})
	wireAllowedCloudAccel(t, s)
	var got []string
	s.Ops = func(argv []string) (any, error) {
		got = argv
		return map[string]any{"stdout": "runtime: pc"}, nil
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/acceleration/install", nil)
	rr := httptest.NewRecorder()
	s.mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || len(got) != 3 || got[0] != "config" || got[1] != "form" || got[2] != "pc" {
		t.Fatalf("status=%d argv=%v body=%s", rr.Code, got, rr.Body.String())
	}
}

func TestDesktopAccelerationRejectsInvalidDomain(t *testing.T) {
	s := NewServer(Config{ProxyConfDir: t.TempDir()})
	s.ProxyLoad = func(string) (*domain.ProxyIntentState, error) { return &domain.ProxyIntentState{}, nil }
	req := httptest.NewRequest(http.MethodPut, "/api/v1/acceleration", bytes.NewBufferString(`{"custom_domains":["https://example.com"]}`))
	rr := httptest.NewRecorder()
	s.mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestDesktopAccelerationApplyRejectsGET(t *testing.T) {
	s := NewServer(Config{ProxyConfDir: t.TempDir()})
	s.ProxyLoad = func(string) (*domain.ProxyIntentState, error) {
		return &domain.ProxyIntentState{Desktop: &domain.DesktopAccelerationConfig{Enabled: true}}, nil
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/acceleration/apply", nil)
	rr := httptest.NewRecorder()
	s.mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /apply status=%d, want 405 body=%s", rr.Code, rr.Body.String())
	}
}

func TestDesktopGlobalModeWithoutDNS(t *testing.T) {
	s := NewServer(Config{ProxyConfDir: t.TempDir()})
	wireAllowedCloudAccel(t, s)
	wireProxyStore(s)
	var commands []string
	active := "state=stopped"
	s.Ops = func(argv []string) (any, error) {
		if len(argv) > 0 && argv[0] == "node-status" {
			return map[string]any{"stdout": "{}"}, nil
		}
		commands = append(commands, strings.Join(argv, " "))
		return map[string]any{"stdout": active}, nil
	}
	request := func(method, path, body string) {
		t.Helper()
		rr := httptest.NewRecorder()
		s.mux.ServeHTTP(rr, httptest.NewRequest(method, "/api/v1/acceleration"+path, strings.NewReader(body)))
		if rr.Code != 200 {
			t.Fatal(rr.Code, rr.Body.String())
		}
	}
	request("PUT", "", `{"enabled":true,"global_mode":true,"dns_enabled":false}`)
	request("POST", "/apply", "")
	st, _, err := s.loadProxyState()
	if err != nil || !st.Desktop.GlobalMode || st.Desktop.DNSEnabled || strings.Join(commands, ",") != "proxy check-global,proxy dns-hook status,proxy dns-hook start" {
		t.Fatal(commands, err)
	}
	active = "routes_only=true state=running"
	commands = nil
	request("POST", "/apply", "")
	if len(commands) != 1 {
		t.Fatal(commands)
	}
	request("PUT", "", `{"enabled":true,"global_mode":false,"dns_enabled":false}`)
	commands = nil
	request("POST", "/apply", "")
	if strings.Join(commands, ",") != "proxy dns-hook status,proxy dns-hook stop --preserve-intent" {
		t.Fatal(commands)
	}
	request("PUT", "", `{"enabled":true,"global_mode":true,"dns_enabled":true,"dns_sources":["tenant"]}`)
	commands = nil
	request("POST", "/apply", "")
	if strings.Join(commands, ",") != "proxy dns-hook status,proxy dns-hook stop --preserve-intent,proxy dns-hook start" {
		t.Fatal(commands)
	}
}

func TestActiveExitRequiresCurrentReachableProbe(t *testing.T) {
	st := &domain.ProxyIntentState{Desktop: &domain.DesktopAccelerationConfig{Enabled: true}, Local: &domain.StampedProxyPolicy{Policy: domain.ProxyPolicy{Exits: []domain.ProxyExit{{NodeID: "1", Enabled: true}, {NodeID: "2", Enabled: true}}}}}
	probe := map[string]any{"node_id": "2", "reachable": true}
	rt := map[string]any{"active": true, "exit_probe": probe}
	if activeAccelerationExitNodeID(st, nil) != "" || activeAccelerationExitNodeID(st, rt) != "2" {
		t.Fatal("configured first exit shadowed probe")
	}
	probe["reachable"] = false
	if activeAccelerationExitNodeID(st, rt) != "" {
		t.Fatal("unreachable shown active")
	}
	probe["reachable"] = true
	probe["node_id"] = "3"
	if activeAccelerationExitNodeID(st, rt) != "" {
		t.Fatal("stale selection shown active")
	}
}

func TestDesktopAccelerationRestartWorksOfflineAndForcesHookBounce(t *testing.T) {
	s := NewServer(Config{ProxyConfDir: t.TempDir()})
	st := &domain.ProxyIntentState{}
	s.ProxyLoad = func(string) (*domain.ProxyIntentState, error) { return st, nil }
	s.ProxySave = func(_ string, next *domain.ProxyIntentState) error { st = next; return nil }
	var commands []string
	hookAlive := true
	s.Ops = func(argv []string) (any, error) {
		commands = append(commands, strings.Join(argv, " "))
		if len(argv) >= 3 && argv[0] == "proxy" && argv[1] == "dns-hook" && argv[2] == "status" {
			if hookAlive {
				return map[string]any{"stdout": "dns-hook: pid=42 alive=true wanted=true state=running active=true listen_default=127.0.0.1:53 pins=1 domains=10 routes=2\n"}, nil
			}
			return map[string]any{"stdout": "dns-hook: pid=0 alive=false wanted=true state=stopped active=false listen_default=127.0.0.1:53 pins=0 domains=0 routes=0\n"}, nil
		}
		if len(argv) >= 3 && argv[0] == "proxy" && argv[1] == "dns-hook" && argv[2] == "stop" {
			hookAlive = false
		}
		if len(argv) >= 3 && argv[0] == "proxy" && argv[1] == "dns-hook" && argv[2] == "start" {
			hookAlive = true
		}
		return map[string]any{"stdout": "ok"}, nil
	}

	// 未配置时重启应返回 409，不绕过开启门控。
	req := httptest.NewRequest(http.MethodPost, "/api/v1/acceleration/restart", nil)
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("unconfigured restart status=%d want 409", rec.Code)
	}

	// GET 方法应返回 405。
	reqGet := httptest.NewRequest(http.MethodGet, "/api/v1/acceleration/restart", nil)
	recGet := httptest.NewRecorder()
	s.mux.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET restart status=%d want 405", recGet.Code)
	}

	// 保存已开启配置（无云凭证、无 Relay），验证离线可重启。
	putReq := httptest.NewRequest(http.MethodPut, "/api/v1/acceleration", strings.NewReader(`{"enabled":true,"dns_enabled":true,"dns_sources":["tenant"]}`))
	putRec := httptest.NewRecorder()
	s.mux.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT status=%d body=%s", putRec.Code, putRec.Body.String())
	}

	// hook 当前 alive=true 时，restart 必须先 stop --preserve-intent 再 start（真正重启，而不是空转）。
	commands = nil
	hookAlive = true
	req = httptest.NewRequest(http.MethodPost, "/api/v1/acceleration/restart", nil)
	rec = httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("offline restart (running) status=%d body=%s", rec.Code, rec.Body.String())
	}
	wantRunning := "proxy dns-hook status,proxy dns-hook stop --preserve-intent,proxy dns-hook start"
	if strings.Join(commands, ",") != wantRunning {
		t.Fatalf("restart commands=%q want %q", strings.Join(commands, ","), wantRunning)
	}

	// hook 当前已死（alive=false）时，restart 应直接 status + start 拉起，不依赖云端。
	commands = nil
	hookAlive = false
	req = httptest.NewRequest(http.MethodPost, "/api/v1/acceleration/restart", nil)
	rec = httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("offline restart (stopped) status=%d body=%s", rec.Code, rec.Body.String())
	}
	wantStopped := "proxy dns-hook status,proxy dns-hook start"
	if strings.Join(commands, ",") != wantStopped {
		t.Fatalf("restart stopped commands=%q want %q", strings.Join(commands, ","), wantStopped)
	}

	// 禁用配置后，restart 必须被 409 拒绝（不能用 restart 绕过首次开启的云端权限门控）。
	putOff := httptest.NewRequest(http.MethodPut, "/api/v1/acceleration", strings.NewReader(`{"enabled":false,"dns_enabled":false,"dns_sources":["tenant"]}`))
	putOffRec := httptest.NewRecorder()
	s.mux.ServeHTTP(putOffRec, putOff)
	if putOffRec.Code != http.StatusOK {
		t.Fatalf("PUT off status=%d", putOffRec.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "/api/v1/acceleration/restart", nil)
	rec = httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("disabled restart status=%d want 409", rec.Code)
	}
}
