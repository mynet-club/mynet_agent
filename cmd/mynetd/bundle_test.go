package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

// ── 夹具 ─────────────────────────────────────────────────────

// validEnvelope 用**真的**编码器造一份 envelope。
// 不手写 JSON 字符串：那样测的是「我写的字符串能被解析」，而不是「两端形状一致」。
func validEnvelope(t *testing.T, generation string) []byte {
	t.Helper()
	env := &domain.BundleEnvelope{
		SchemaVersion: 2,
		Generation:    generation,
		GeneratedAt:   "2026-09-25T00:00:00Z",
		Node:          domain.NodeRef{ID: "1245816621804034", Interface: "gnb0", MTU: 1400},
		Driver:        domain.VPNDriverType("gnb"),
		Network:       domain.NetworkIntent{Addresses: []string{"10.23.0.5/24"}},
	}
	// checksum 用**真算法**回填（先编空的一份，算出值再编一遍）—— 夹具即「合法包」，
	// 否则整套测试都会打 checksum 告警，噪音掩盖真信号。故意不匹配另有
	// validEnvelopeBadChecksum。
	raw, err := domain.EncodeBundleEnvelope(env)
	if err != nil {
		t.Fatalf("EncodeBundleEnvelope: %v", err)
	}
	sum, err := domain.ComputeBundleChecksum(raw)
	if err != nil {
		t.Fatalf("ComputeBundleChecksum: %v", err)
	}
	env.Checksum = sum
	raw, err = domain.EncodeBundleEnvelope(env)
	if err != nil {
		t.Fatalf("EncodeBundleEnvelope(回填 checksum): %v", err)
	}
	return raw
}

// validEnvelopeBadChecksum 同 validEnvelope，但 checksum 故意写错 —— 供「只核不拦」用例。
func validEnvelopeBadChecksum(t *testing.T, generation string) []byte {
	t.Helper()
	env, err := domain.DecodeBundleEnvelope(validEnvelope(t, generation))
	if err != nil {
		t.Fatalf("DecodeBundleEnvelope: %v", err)
	}
	env.Checksum = "sha256:" + strings.Repeat("0", 64)
	raw, err := domain.EncodeBundleEnvelope(env)
	if err != nil {
		t.Fatalf("EncodeBundleEnvelope(bad): %v", err)
	}
	return raw
}

// tempStore 把 MYNET_HOME 指到临时目录，于是 shared.VarDir() 落在里面 ——
// 与 mynet/cmd_refresh.go 的 varDir() 同一套口径，不会碰到真实的 ~/.mynet。
func tempStore(t *testing.T) *bundleStore {
	t.Helper()
	t.Setenv("MYNET_HOME", t.TempDir())
	t.Setenv("MYNET_DATA_HOME", "")
	return testBundleStore("1245816621804034")
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("读 %s: %v", p, err)
	}
	return raw
}

// ── Save：校验后落盘 ─────────────────────────────────────────

func TestBundleSaveWritesDecodableFile(t *testing.T) {
	s := tempStore(t)
	body := validEnvelope(t, "gen-1")

	if err := s.Save(body, `"etag-1"`); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// 落盘的内容必须能被**执行器用的那个解码器**解出来 —— 这才是「两端一致」
	got, err := domain.DecodeBundleEnvelope(mustRead(t, s.path))
	if err != nil {
		t.Fatalf("落盘的文件解不开: %v", err)
	}
	if got.Generation != "gen-1" {
		t.Errorf("generation = %q，期望 gen-1", got.Generation)
	}
	if got.Node.ID != "1245816621804034" || got.Node.Interface != "gnb0" {
		t.Errorf("node 字段丢失: %+v", got.Node)
	}
	if s.ETag() != `"etag-1"` {
		t.Errorf("etag 未持久化，读回 %q", s.ETag())
	}
	// 路径口径：必须就是 mynet refresh-* 读的那个位置
	if filepath.Base(s.path) != "bundle.json" || filepath.Base(filepath.Dir(s.path)) != "var" {
		t.Errorf("落盘路径 %s 不是 <MYNET_HOME>/var/bundle.json —— 执行器读不到", s.path)
	}
	if _, err := os.Stat(s.path + ".tmp"); !os.IsNotExist(err) {
		t.Error("临时文件没被 rename 掉，留下了 .tmp")
	}
}

// 不校验就写盘会把好配置换成垃圾，而且下次条件请求还带着旧 etag 拿 304，
// 于是节点**永久**卡在坏配置上。这条测的就是那个不可逆。
func TestBundleSaveRefusesGarbageAndKeepsGoodCopy(t *testing.T) {
	s := tempStore(t)
	good := validEnvelope(t, "gen-good")
	if err := s.Save(good, `"etag-good"`); err != nil {
		t.Fatalf("Save(good): %v", err)
	}
	before := mustRead(t, s.path)

	for _, tc := range []struct {
		name string
		body []byte
	}{
		{"后端的业务错误体", []byte(`{"success":false,"error":"bundle 获取失败"}`)},
		{"relay/nginx 的 HTML 错误页", []byte(`<html><head><title>502 Bad Gateway</title></head></html>`)},
		{"空体", []byte(``)},
		{"截断的 JSON", validEnvelope(t, "gen-x")[:40]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := s.Save(tc.body, `"etag-bad"`); err == nil {
				t.Fatal("非法体竟然被接受了 —— 会覆盖掉好配置")
			}
			if after := mustRead(t, s.path); string(after) != string(before) {
				t.Error("好配置被改动了")
			}
			if s.ETag() != `"etag-good"` {
				t.Errorf("etag 被写成 %q —— 下次会拿它去条件请求，于是永久卡在坏配置", s.ETag())
			}
		})
	}
}

// checksum **只核不拦**：值对不上也放行（记 warning），不拒绝落盘 ——
// 硬拒绝的代价是「两端 canonical 一旦有差异就拒绝所有包」，先用告警换可见性。
func TestBundleSaveAcceptsChecksumMismatchWarnOnly(t *testing.T) {
	s := tempStore(t)
	body := validEnvelopeBadChecksum(t, "gen-mismatch")
	if err := domain.VerifyBundleChecksum(body); err == nil {
		t.Fatal("夹具 checksum 本该不匹配，否则这条测试测不到东西")
	}
	if err := s.Save(body, `"etag-m"`); err != nil {
		t.Fatalf("checksum 不匹配应放行（仅告警），实际被拒: %v", err)
	}
	if string(mustRead(t, s.path)) != string(body) {
		t.Error("落盘内容应与入参一致")
	}
}

// ── Sync：200 / 304 / 错误 ───────────────────────────────────
func TestBundleSyncUpdatedThenUnchanged(t *testing.T) {
	s := tempStore(t)
	body := validEnvelope(t, "gen-1")
	var seenINM []string

	fetch := func(_ context.Context, ifNoneMatch string) (int, string, []byte, error) {
		seenINM = append(seenINM, ifNoneMatch)
		if ifNoneMatch == "" {
			return http.StatusOK, `"etag-1"`, body, nil
		}
		return http.StatusNotModified, `"etag-1"`, nil, nil
	}

	status, err := s.Sync(context.Background(), fetch)
	if err != nil || status != "updated" {
		t.Fatalf("首拉 = (%q, %v)，期望 (updated, nil)", status, err)
	}
	first := mustRead(t, s.path)

	// 第二次必须带上刚存下的 etag，且 304 时**不动文件**
	status, err = s.Sync(context.Background(), fetch)
	if err != nil || status != "unchanged" {
		t.Fatalf("二拉 = (%q, %v)，期望 (unchanged, nil) —— 304 不是失败", status, err)
	}
	if len(seenINM) != 2 || seenINM[0] != "" || seenINM[1] != `"etag-1"` {
		t.Errorf("If-None-Match 序列 = %q，期望 [\"\" `\"etag-1\"`]", seenINM)
	}
	if string(mustRead(t, s.path)) != string(first) {
		t.Error("304 却改动了 bundle.json")
	}
}

// 拉取失败不能把本地缓存搞坏：节点可能正靠上一版配置跑着。
func TestBundleSyncErrorLeavesCacheAlone(t *testing.T) {
	s := tempStore(t)
	good := validEnvelope(t, "gen-good")
	if err := s.Save(good, `"etag-good"`); err != nil {
		t.Fatalf("Save: %v", err)
	}
	before := mustRead(t, s.path)

	for _, tc := range []struct {
		name string
		code int
		body []byte
	}{
		{"401（签名/密钥不对）", http.StatusUnauthorized, []byte(`{"message":"Unauthenticated."}`)},
		{"500", http.StatusInternalServerError, []byte(`{"success":false}`)},
		{"404（节点不存在）", http.StatusNotFound, []byte(`{"success":false,"error":"Node not found"}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.Sync(context.Background(), func(context.Context, string) (int, string, []byte, error) {
				return tc.code, "", tc.body, nil
			})
			if err == nil {
				t.Fatalf("%d 竟然没报错", tc.code)
			}
			if !strings.Contains(err.Error(), strings.TrimSpace(tc.name[:3])) {
				t.Errorf("错误信息里没有状态码：%v", err)
			}
			if string(mustRead(t, s.path)) != string(before) {
				t.Error("失败却改动了本地缓存")
			}
		})
	}
}

// ── fetchBundle：真 HTTP + 真签名 ────────────────────────────

// 这条测的是**签名口径**：path 差一个前导斜杠就全 401，而症状是「鉴权失败」
// 不是「路径写错」（backclient.go 顶部记的那个坑）。所以既要断言 path 字面值，
// 也要用真 signer 反验一次。
func TestFetchBundleSignsPathAndForwardsConditional(t *testing.T) {
	var gotMethod, gotPath, gotTS, gotSig, gotNode, gotINM string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Query().Get("path")
		gotTS = r.Header.Get("X-Timestamp")
		gotSig = r.Header.Get("X-Node-Signature")
		gotNode = r.Header.Get("X-Node-Id")
		gotINM = r.Header.Get("If-None-Match")
		w.Header().Set("ETag", `"etag-srv"`)
		w.Header().Set("Cache-Control", "private, no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(validEnvelope(t, "gen-srv"))
	}))
	defer srv.Close()

	ident, err := loadNodeIdentity(writeConf(t, validConf()))
	if err != nil {
		t.Fatal(err)
	}
	bc := &backClient{relayBase: srv.URL + "/v1/relay", id: ident, hc: srv.Client()}

	code, etag, body, err := bc.fetchBundle(context.Background(), `"etag-prev"`)
	if err != nil {
		t.Fatalf("fetchBundle: %v", err)
	}
	if code != http.StatusOK {
		t.Errorf("code = %d，期望 200", code)
	}
	if gotMethod != http.MethodGet {
		t.Errorf("method = %s，期望 GET", gotMethod)
	}
	if gotPath != "/api/v1/node/bundle" {
		t.Errorf("path = %q，期望 /api/v1/node/bundle（差一个斜杠就全 401）", gotPath)
	}
	if gotNode != ident.nodeID {
		t.Errorf("X-Node-Id = %q，期望 %q", gotNode, ident.nodeID)
	}
	if gotINM != `"etag-prev"` {
		t.Errorf("If-None-Match = %q，期望原样透传", gotINM)
	}
	if etag != `"etag-srv"` {
		t.Errorf("etag = %q，期望从响应头读到", etag)
	}
	// GET 无体，签的必须是空体的 sha256
	if !ident.signer.Verify(gotMethod, gotPath, gotTS, "", gotSig) {
		t.Error("用空体验签失败 —— 签名口径不对，后端侧会 401")
	}
	if _, err := domain.DecodeBundleEnvelope(body); err != nil {
		t.Errorf("响应体解不开: %v", err)
	}
}

// 304 是正常结果，不是错误。把它当错误会让「配置没变」在日志里看起来像故障。
func TestFetchBundleHandles304(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", r.Header.Get("If-None-Match"))
		w.WriteHeader(http.StatusNotModified)
	}))
	defer srv.Close()

	ident, err := loadNodeIdentity(writeConf(t, validConf()))
	if err != nil {
		t.Fatal(err)
	}
	bc := &backClient{relayBase: srv.URL + "/v1/relay", id: ident, hc: srv.Client()}

	code, etag, body, err := bc.fetchBundle(context.Background(), `"etag-9"`)
	if err != nil {
		t.Fatalf("304 不该报错: %v", err)
	}
	if code != http.StatusNotModified {
		t.Errorf("code = %d，期望 304", code)
	}
	if len(body) != 0 {
		t.Errorf("304 却带了 %d 字节体", len(body))
	}
	if etag != `"etag-9"` {
		t.Errorf("etag = %q", etag)
	}
}

// ── 事件：bundle_changed 必须「先拉后刷」─────────────────────
// 日志收集用 events_test.go 里既有的 logSink / waitLog（同一包，不重复造）。

func TestBundleChangedPullsBeforeRefresh(t *testing.T) {
	ex := &recordingExec{}
	sink := &logSink{}
	d := newEventDispatcher("n1", ex.run, nil, nil)
	d.logf = sink.printf

	var order []string
	var mu sync.Mutex
	d.setBundleSyncer(func(context.Context) (string, error) {
		mu.Lock()
		order = append(order, "sync")
		mu.Unlock()
		return "updated", nil
	})
	// exec 侧也记一笔顺序：只有「sync 在 exec 之前」才说明真的先拉后刷
	origRun := ex.run
	d.exec = func(argv []string) (string, string, error) {
		mu.Lock()
		order = append(order, "exec")
		mu.Unlock()
		return origRun(argv)
	}

	d.Handle("bundle_changed", nil)
	// 3 步：refresh-config → service start → apply --auto（见 runBundleLifecycle）
	if !ex.waitCalls(t, 3) {
		t.Fatalf("生命周期三步没跑全；日志：%s", sink.joined())
	}

	mu.Lock()
	defer mu.Unlock()
	// 顺序断言从 [sync exec] 升级为 [sync exec exec exec]：
	// 「先拉后刷」这条性质仍然是重点（先刷后拉等于刷了个旧配置），
	// 但现在还要钉住**三步的先后** —— refresh-config 必须在 service start 之前
	// （否则起的是旧配置），service reload 必须在 apply 之前
	// （`ip route … dev gnb_tun` 要求接口已存在）。
	if len(order) != 4 || order[0] != "sync" {
		t.Fatalf("执行顺序 = %v，期望 [sync exec exec exec]", order)
	}
	calls := ex.snapshot()
	// 第 2 步是 **reload** 而不是 start：start 在驱动已在跑时会短路，
	// 而 gnb 的 HotReload 是 false → 配置改了不生效（实测撞过：
	// route.conf 里有新对端、gnb_ctl 的对端列表里却没有它）
	for i, want := range []string{"refresh-config", "service reload", "apply --auto"} {
		if !strings.Contains(calls[i], want) {
			t.Errorf("第 %d 步 argv = %q，期望含 %q（完整顺序：%v）", i+1, calls[i], want, calls)
		}
	}
	// service reload 不带驱动名：执行器会从 bundle 的 driver 字段取，
	// 守护进程不该硬编码驱动类型（拼空串会被当成「指定了叫 "" 的驱动」）
	if strings.HasSuffix(strings.TrimSpace(calls[1]), "reload ") || strings.Contains(calls[1], `""`) {
		t.Errorf("service reload 不该带空的驱动名占位：argv = %q", calls[1])
	}
	if !sink.waitLog(t, "bundle updated") {
		t.Errorf("日志没说明拉取结果；日志：%s", sink.joined())
	}
}

// 拉取失败时**不该**去跑 refresh：那样报出来的是「读 bundle 失败」，
// 会把「上游没拉到」和「本地刷新坏了」两种故障混成一条日志。
func TestBundleChangedSkipsRefreshWhenSyncFails(t *testing.T) {
	ex := &recordingExec{}
	sink := &logSink{}
	d := newEventDispatcher("n1", ex.run, nil, nil)
	d.logf = sink.printf
	d.setBundleSyncer(func(context.Context) (string, error) {
		return "", context.DeadlineExceeded
	})

	d.Handle("bundle_changed", nil)
	if !sink.waitLog(t, "bundle 拉取失败") {
		t.Fatalf("没记录拉取失败；日志：%s", sink.joined())
	}
	if n := len(ex.snapshot()); n != 0 {
		t.Errorf("拉取失败却仍跑了 %d 次 refresh", n)
	}
}

// 未装配（没配 gateway / 无节点身份）时必须**说清缺什么**，
// 而不是静默忽略 —— 静默的症状是「后端改了配置但节点毫无反应」。
func TestBundleChangedWithoutSyncerLogsWhatIsMissing(t *testing.T) {
	ex := &recordingExec{}
	sink := &logSink{}
	d := newEventDispatcher("n1", ex.run, nil, nil)
	d.logf = sink.printf

	d.Handle("bundle_changed", nil)
	if !sink.waitLog(t, "bundle 拉取链未装配") {
		t.Fatalf("没说明缺什么；日志：%s", sink.joined())
	}
	if n := len(ex.snapshot()); n != 0 {
		t.Errorf("未装配却跑了 %d 次 refresh", n)
	}
}

// route_changed 不依赖后端下发的配置包，**不该**触发拉取。
func TestRouteChangedDoesNotPullBundle(t *testing.T) {
	ex := &recordingExec{}
	sink := &logSink{}
	d := newEventDispatcher("n1", ex.run, nil, nil)
	d.logf = sink.printf
	pulled := false
	d.setBundleSyncer(func(context.Context) (string, error) {
		pulled = true
		return "updated", nil
	})

	d.Handle("route_changed", nil)
	if !ex.waitCalls(t, 1) {
		t.Fatalf("refresh-routes 没被触发；日志：%s", sink.joined())
	}
	if pulled {
		t.Error("route_changed 触发了 bundle 拉取 —— 它不需要配置包")
	}
	if !strings.Contains(ex.snapshot()[0], "refresh-routes") {
		t.Errorf("argv = %q，期望 refresh-routes", ex.snapshot()[0])
	}
}

func testBundleStore(node string) *bundleStore {
	id := &nodeIdentity{nodeID: node}
	return newBundleStore(&backClient{id: id})
}

func (s *bundleStore) Save(body []byte, tag string) error {
	_, err := s.Sync(context.Background(), func(context.Context, string) (int, string, []byte, error) { return http.StatusOK, tag, body, nil })
	return err
}

func (s *bundleStore) ETag() string {
	b, _ := os.ReadFile(s.etagPath)
	return strings.TrimSpace(string(b))
}

func TestBundleIdentityReloadDuringFetch(t *testing.T) {
	s := tempStore(t)
	id := s.client.currentIdentity()
	good := validEnvelope(t, "old")
	if err := s.Save(good, "old"); err != nil {
		t.Fatal(err)
	}
	_, err := s.Sync(context.Background(), func(context.Context, string) (int, string, []byte, error) {
		s.client.id = &nodeIdentity{nodeID: id.nodeID}
		return 200, "late", validEnvelope(t, "late"), nil
	})
	if err == nil || string(mustRead(t, s.path)) != string(good) {
		t.Fatal("stale response committed")
	}
	_, err = s.Sync(context.Background(), func(_ context.Context, tag string) (int, string, []byte, error) {
		if tag != "" {
			t.Fatal("reloaded signer inherited validator")
		}
		return 304, "", nil, nil
	})
	if err == nil {
		t.Fatal("accepted unsolicited 304")
	}
	s.client.id = &nodeIdentity{nodeID: "other"}
	if s.Save(good, "wrong") == nil || s.ETag() != "old" {
		t.Fatal("wrong node replaced cache")
	}
}

func TestBundleRetryNeverForwardsValidatorToReplacement(t *testing.T) {
	id, e := loadNodeIdentity(writeConf(t, validConf()))
	if e != nil {
		t.Fatal(e)
	}
	s := tempStore(t)
	s.client.id = id
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Node-Id") != id.nodeID {
			t.Error("retry used another node")
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	s.client.relayBase = srv.URL
	s.client.hc = srv.Client()
	s.client.authTracker.Record(http.StatusUnauthorized, false)
	s.client.setIdentityReloader(func() (*nodeIdentity, error) { return &nodeIdentity{nodeID: "other", signer: id.signer}, nil }, nil)
	if _, err := s.Sync(context.Background(), s.client.fetchBundle); err == nil || !strings.Contains(err.Error(), "signer changed") {
		t.Fatalf("retry was not rejected: %v", err)
	}
}
