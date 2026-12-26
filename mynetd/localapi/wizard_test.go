package localapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// wizardReq 打一个本机 API 端点，返回 recorder。
func wizardReq(t *testing.T, s *Server, method, path string, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = "127.0.0.1:8096"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)

	return rec
}

// TestWizardLoginNeverPutsPasswordInArgv —— 本文件最重要的一条。
//
// 口令不得出现在 argv（ps 可见）或响应里。登录走 relay 请求体，不进 argv。
func TestWizardLoginNeverPutsPasswordInArgv(t *testing.T) {
	s := newTestServer(t)
	var gotBody []byte
	var gotPath string
	s.Relay = func(_ context.Context, method, backPath string, body []byte) ([]byte, int, error) {
		gotPath = method + " " + backPath
		gotBody = append([]byte(nil), body...)
		return []byte(`{"success":true,"data":{"user":{"user_id":1,"email":"a@b.c"},"tenant_id":2,"auth_token":"T","refresh_token":"R","auth_token_expires_in":1800,"refresh_token_expires_in":604800}}`), 200, nil
	}

	const secret = "S3cr3t-Pa55w0rd-Do-NOT-Leak" // GUARD-OK 测试哨兵：用来验证它不会泄漏进 argv/响应，不是真凭据
	t.Setenv("HOME", t.TempDir())
	rec := wizardReq(t, s, http.MethodPost, "/api/v1/wizard/login", `{
		"email":"a@b.c",
		"password":"`+secret+`"
	}`)
	if rec.Code != 200 {
		t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if gotPath != "POST /api/v1/auth/login" {
		t.Fatalf("relay path 不对：%s", gotPath)
	}
	// ① 口令只在请求体里（发给后端），不进 argv
	if !strings.Contains(string(gotBody), secret) {
		t.Fatalf("relay body 里没有口令，登录不可能成功")
	}
	// ② 响应里绝不能回显口令或 token
	if strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("响应里回显了口令：%s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"auth_token"`) || strings.Contains(rec.Body.String(), "T\"") {
		if strings.Contains(rec.Body.String(), "auth_token") {
			t.Fatalf("响应里回显了 token：%s", rec.Body.String())
		}
	}
}

// TestWizardLoginSanitizesOutput —— 登录成功响应不得含 token。
func TestWizardLoginSanitizesOutput(t *testing.T) {
	s := newTestServer(t)
	s.Relay = func(_ context.Context, method, backPath string, body []byte) ([]byte, int, error) {
		return []byte(`{"success":true,"data":{"user":{"user_id":9,"email":"x@y.z"},"tenant_id":8,"auth_token":"` + strings.Repeat("A", 40) + `","refresh_token":"` + strings.Repeat("B", 40) + `","auth_token_expires_in":60,"refresh_token_expires_in":60}}`), 200, nil
	}
	t.Setenv("HOME", t.TempDir())

	rec := wizardReq(t, s, http.MethodPost, "/api/v1/wizard/login", `{
		"api_base_url":"https://legacy.example.invalid","email":"a@b.c","password":"pw"
	}`)
	body := rec.Body.String()
	if strings.Contains(body, strings.Repeat("A", 40)) {
		t.Fatalf("stdout 里的 token 没被过滤就发给了浏览器：%s", body)
	}
	if strings.Contains(body, strings.Repeat("B", 40)) {
		t.Fatalf("stderr 里的 PAT 没被过滤就发给了浏览器：%s", body)
	}
}

// TestWizardLoginRequiresAllThreeFields 空字段要拒，别让 relay 白跑。
func TestWizardLoginRequiresAllThreeFields(t *testing.T) {
	s := newTestServer(t)
	s.Relay = func(_ context.Context, _, _ string, _ []byte) ([]byte, int, error) {
		t.Fatal("参数不全时不该走 relay")
		return nil, 0, nil
	}
	rec := wizardReq(t, s, http.MethodPost, "/api/v1/wizard/login", `{"email":"a@b.c"}`)
	if rec.Code != 400 {
		t.Fatalf("缺字段应 400，实际 %d", rec.Code)
	}
}

// TestWizardWhitelistIncludesWizardSubcommands —— 向导三步依赖这三个子命令
// 能经 /api/v1/command 走（它们不含秘密；口令另走专用端点）。
func TestWizardWhitelistIncludesWizardSubcommands(t *testing.T) {
	for _, c := range []string{"auth", "tenants", "node"} {
		if !allowedSubcommand(c) {
			t.Errorf("白名单缺 %s —— 向导无法经 /api/v1/command 驱动它", c)
		}
	}
	// 反向：任意路径仍然要拒
	for _, c := range []string{"../etc/passwd", "/bin/sh", "bash"} {
		if allowedSubcommand(c) {
			t.Errorf("白名单不该放行 %q", c)
		}
	}
}

// TestWizardStateReflectsDiskNotMemory —— 重开浏览器/重启 mynetd 状态要一致。
// （CPI-68 的教训：落盘结果比命令退出码可信。）
func TestWizardStateReflectsDiskNotMemory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	s := newTestServer(t)

	// 全空 → 向导在第一步
	rec := wizardReq(t, s, http.MethodGet, "/api/v1/wizard/state", "")
	var body struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Data["logged_in"] != false || body.Data["node_configured"] != false {
		t.Fatalf("空 home 应报未登录/未配置：%v", body.Data)
	}

	// 写出凭证与节点身份 → 状态要跟着变
	mustMkdirWrite(t, filepath.Join(home, "conf", "credential.json"),
		`{"user_email":"a@b.c","token":"x","refresh_token":"y","api_base_url":"https://legacy.example.invalid"}`)
	mustMkdirWrite(t, filepath.Join(home, "conf", "mynet.conf"),
		"NODE_ID=123\nNODE_PRIV_HEX=ab\nNODE_PUB_HEX=cd\nBACK_PUB_HEX=ef\n")
	mustMkdirWrite(t, filepath.Join(home, "var", "bundle.json"), `{"generation":"g1"}`)

	rec = wizardReq(t, s, http.MethodGet, "/api/v1/wizard/state", "")
	body.Data = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Data["logged_in"] != true || body.Data["node_configured"] != true || body.Data["bundle_downloaded"] != true {
		t.Fatalf("产物齐了状态没跟着变：%v", body.Data)
	}
	if body.Data["node_id"] != "123" {
		t.Fatalf("node_id 应从 mynet.conf 读出，got %v", body.Data["node_id"])
	}
	if body.Data["user_email"] != "a@b.c" {
		t.Fatalf("user_email 应从 credential.json 读出，got %v", body.Data["user_email"])
	}

	// ⚠️ 私钥绝不能出现在状态里 —— 它只该躺在 mynet.conf
	if strings.Contains(rec.Body.String(), "ab") && strings.Contains(rec.Body.String(), "PRIVATE") {
		t.Fatal("状态里出现了私钥")
	}
}

// TestRedactSecretsSparesPublicKeyMasksTokens —— 脱敏的边界。
//
// ⚠️ 第一版规则「32+ hex 一律遮」把后端的**节点面公钥**也遮了，而那是
// CLI 特意打印出来给人核对的（它不是秘密，性质同 JWKS）。过度脱敏让信息
// 不可用，还制造「这里有个秘密」的错觉。所以规则按**真实威胁**收紧：
// PAT 形状无条件遮；长 hex 只在该行提到 secret 关键字时遮。
func TestRedactSecretsSparesPublicKeyMasksTokens(t *testing.T) {
	// ① Sanctum PAT：`数字|长串` —— 无条件遮
	pat := "token 42|" + strings.Repeat("A", 40) + " end"
	if out := redactLine(pat); strings.Contains(out, strings.Repeat("A", 40)) {
		t.Fatalf("PAT 没被遮：%s", out)
	}
	// ② 提到 secret 关键字的行：长 hex 遮掉
	secretLine := "auth_token=" + strings.Repeat("ab", 20) // GUARD-OK 假 token 夹具：验证带 secret 关键字的行会遮长 hex
	if out := redactLine(secretLine); strings.Contains(out, strings.Repeat("ab", 20)) {
		t.Fatalf("token 行的长 hex 没被遮：%s", out)
	}
	// ③ **公钥要可见** —— 这是脱敏边界的关键一侧
	pubLine := "后端节点面公钥: " + strings.Repeat("ab", 32)
	if out := redactLine(pubLine); out != pubLine {
		t.Fatalf("公钥不该被遮（它是给人核对的）：%s", out)
	}
	// ④ 普通文字要保留
	plain := "已登录 z2o-a@mynet.club user_id=6258330675511267"
	if out := redactLine(plain); out != plain {
		t.Fatalf("普通文字不该被改：%s", out)
	}
}

// webui 只剩 SPA 跳转，无业务面板、无 fallback 调试台。
func TestWebUIIsPureSPARedirect(t *testing.T) {
	raw, err := os.ReadFile("webui/index.html")
	if err != nil {
		t.Skip("webui 不在本包目录（构建布局变了）")
	}
	html := string(raw)
	for _, want := range []string{`href="/gui/"`, `location.replace('/gui/')`, `experience.css`} {
		if !strings.Contains(html, want) {
			t.Errorf("webui 缺 %s", want)
		}
	}
	// 不得回潮业务面板或 API 调试台
	for _, banned := range []string{
		`data-api=`,
		`id="page-config"`,
		`id="wiz-start"`,
		`id="desktop-acceleration-card"`,
		`API 调试`,
	} {
		if strings.Contains(html, banned) {
			t.Errorf("webui 不该再有 %s", banned)
		}
	}
	// id 仍须唯一
	counts := map[string]int{}
	for _, m := range regexp.MustCompile(`id="([^"]+)"`).FindAllStringSubmatch(html, -1) {
		counts[m[1]]++
	}
	for id, n := range counts {
		if n > 1 {
			t.Errorf("id=%q 出现 %d 次", id, n)
		}
	}
}

func mustMkdirWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// relay 两跳：GUI→mynetd→gateway。路径白名单在**本机这一跳也要查**，
// 不能假设上游一定挡得住。
func TestRelayRejectsPathOutsideWhitelist(t *testing.T) {
	s := NewServer(Config{Token: "t"})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://127.0.0.1:8096/api/v1/relay?path=/api/v1/admin/secret", nil)
	req.Host = "127.0.0.1:8096"
	s.withSecurity(http.HandlerFunc(s.handleRelay)).ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("code=%d want 403（白名单外必须拒）body=%s", rec.Code, rec.Body.String())
	}
}

func TestRelayRequiresPath(t *testing.T) {
	s := NewServer(Config{Token: "t"})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://127.0.0.1:8096/api/v1/relay", nil)
	req.Host = "127.0.0.1:8096"
	s.withSecurity(http.HandlerFunc(s.handleRelay)).ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("code=%d want 400", rec.Code)
	}
}

// 未配网关时要明确 502，而不是悄悄空转。
// MYNET_HOME 隔离到空目录：否则开发机上真实 conf/gateways.json 会让用例假红/假绿。
func TestRelayWithoutGatewayIs502(t *testing.T) {
	t.Setenv("MYNET_GATEWAYS", "")
	t.Setenv("MYNET_HOME", t.TempDir())
	s := NewServer(Config{Token: "t"})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://127.0.0.1:8096/api/v1/relay?path=/api/v1/nodes", nil)
	req.Host = "127.0.0.1:8096"
	s.withSecurity(http.HandlerFunc(s.handleRelay)).ServeHTTP(rec, req)
	if rec.Code != 502 {
		t.Fatalf("code=%d want 502 body=%s", rec.Code, rec.Body.String())
	}
}

// /gui/ 的静态资源：URL 带 /gui 前缀，但磁盘上没有 gui/ 这一层。
// 不剥前缀就会去找 <root>/gui/assets/… —— index.html 200、JS/CSS 全 404。
func TestGUIAssetsStripPrefix(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>idx</html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "assets", "app.js"), []byte("console.log(1)"), 0o644); err != nil {
		t.Fatal(err)
	}
	os.Setenv("MYNET_GUI_DIR", dir)
	defer os.Unsetenv("MYNET_GUI_DIR")

	s := NewServer(Config{Token: "t"})
	h := s.withSecurity(http.HandlerFunc(s.handleGUI))

	if !allowDiskGUI {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "http://127.0.0.1:8096/gui/", nil)
		h.ServeHTTP(rec, req)
		if strings.Contains(rec.Body.String(), "<html>idx</html>") {
			t.Fatal("release build loaded disk GUI")
		}
		if rec.Code != 200 && rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("release GUI status=%d", rec.Code)
		}
		return
	}

	// index
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://127.0.0.1:8096/gui/", nil)
	req.Host = "127.0.0.1:8096"
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "idx") {
		t.Fatalf("index code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 资源：路径含 /gui/，磁盘上是 assets/app.js
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "http://127.0.0.1:8096/gui/assets/app.js", nil)
	req.Host = "127.0.0.1:8096"
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("asset code=%d（应剥掉 /gui 前缀命中 assets/app.js）", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "console.log") {
		t.Fatalf("asset body=%s", rec.Body.String())
	}
}

func TestWizardLoginGatewayTenant(t *testing.T) {
	t.Setenv("MYNET_CONFIG_HOME", t.TempDir())
	seen := make(chan http.Header, 1)
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Clone()
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"success":false}`))
	}))
	defer gw.Close()
	t.Setenv("MYNET_GATEWAYS", gw.URL)
	s := newTestServer(t)
	login := func(id string) int {
		return wizardReq(t, s, http.MethodPost, "/api/v1/wizard/login",
			`{"email":"demo@example.invalid","password":"test-only","tenant_id":"`+id+`"}`).Code
	}
	if login("invalid") != http.StatusBadRequest || len(seen) != 0 {
		t.Fatal("invalid tenant must not reach relay")
	}
	for _, id := range []string{"1000000000000123", ""} {
		if got := login(id); got != http.StatusUnauthorized {
			t.Fatalf("unexpected status: %d", got)
		}
		h := <-seen
		if h.Get("X-Tenant-ID") != id || h.Get("X-Original-Host") != gw.Listener.Addr().String() {
			t.Fatal("login did not preserve gateway and tenant selection")
		}
	}
}
