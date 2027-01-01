// Package localapi — 本机 API / WebUI 入口（D-1 本地 token · D-2 Origin/Host 校验）。
//
// 浏览器只谈本机（127.0.0.1:8096）；平台态经 gateway 的 /v1/relay。
// GUI 零持有后端凭据。
package localapi

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"github.com/mynet-club/mynet_agent/shared/upgradeprotocol"
	"github.com/mynet-club/mynet_agent/shared/utils"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/utc/provision"
	"github.com/mynet-club/mynet_agent/mynetd/nodes"
	"github.com/mynet-club/mynet_agent/shared/creds"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/logger"
)

const DefaultListen = "127.0.0.1:8096"

// Cookie 名与属性（D-1）：HttpOnly + SameSite=Strict，防 XSS 读取与 CSRF。
const AuthCookieName = "mynet_local"

type Config struct {
	Listen string
	// AllowedHosts 允许的 Host 头（D-2 防 DNS rebinding）。空 = 仅 localhost/127.0.0.1/[::1]。
	AllowedHosts []string
	// Token 本地 token；空则首次 GET / 时生成并 Set-Cookie。
	Token string
	// ProxyConfDir 双控状态目录（proxy_intent.json）。空则 conf/local。
	ProxyConfDir string
}

type Server struct {
	remoteMCP       atomic.Pointer[remoteNode]
	deviceReads     accelerationDeviceReads
	bindingRevision atomic.Uint64
	notifications   notificationCache
	xfer            xferService
	runtimeReads    runtimeReads
	// Optional in-process readers. Companion servers keep their own Ops transport.
	NodeStatusJSON        func(activity bool) ([]byte, error)
	DNSHookStatusText     func() ([]byte, error)
	events                runtimeEvents
	desktopLogins         sync.Map // 一次性 state -> *desktopLogin；不落盘
	network               networkService
	UpgradeCheckAgent     func() (UpgradeStatusResponse, error)
	UpgradeCheckComponent func(component string) (UpgradeStatusResponse, error)
	cfg                   Config
	mu                    sync.Mutex
	configMutation        sync.Mutex
	saveRotation          func(*creds.Credential) error
	tok                   string
	mux                   *http.ServeMux
	ln                    net.Listener
	srv                   *http.Server
	drained               chan struct{}
	// Ops 执行器命令分派（mynet <子命令>），由 mynetd 装配注入。
	Ops func(argv []string) (any, error)
	// Relay 向导登录等平台调用：经 gateway 打后端。可注入便于测试。
	Relay func(ctx context.Context, method, backPath string, body []byte) ([]byte, int, error)

	// ExecStdin 向导登录专用：能喂 stdin 的执行器。口令不走 argv ——
	// argv 会进 `ps`，任何本机进程都看得见。与 Ops 同为可注入，
	// 为的是让「口令不进 argv」这条安全性质**可测**，而不是靠肉眼看代码确认。
	ExecStdin func(argv []string, stdin string) (map[string]any, error)
	// ProxyWriteback 本地改 proxy 后回写云端（node-face → gateway → 后端）。
	ProxyWriteback        ProxyWritebackFunc
	CaptureProxyWriteback func() (ProxyWritebackFunc, func() bool)
	// ShareStatusWriteback 本机共享目录启停或配置变更后异步上报云端（node-face → gateway → 后端）。
	ShareStatusWriteback func(running, allowFriends bool, shareName string) error
	// CaptureShareStatus pins the current session before starting a local operation.
	CaptureShareStatus func() func(bool, bool, string) error
	// Proxy 意图读写 / 插件投影（组合根注入，localapi 不 import shared/config / mynet —— B2）
	ProxyLoad               ProxyIntentLoader
	ProxySave               ProxyIntentSaver
	BeginLegacyGatewayWrite func() (func(), error)
	ProxySyncPlugin         func(p *domain.ProxyPolicy) error
	// ProxyPluginExits 读插件壳里**实际生效**的出口（config.exits + max_exits）。
	// 出口不进 intent 的 wire，SyncPluginProxyFromPolicy 在 intent 为空时会保留
	// 插件已有值 —— 只读 intent 的界面会在有出口的节点上误报「尚未选择出口设备」。
	ProxyPluginExits func() (exits []domain.ProxyExit, maxExits int, err error)
	// OnGatewayDNSChanged 网关 DNS 配置或代理开关变更后的通知回调，用于触发 mynetd 立即对账 mynet:1953 常驻进程。
	OnGatewayDNSChanged func()
	// ExitProbe 内存态加速节点探测（若已注入）。nil 时 status 回退解析 stdout。
	ExitProbe func() map[string]any
	// DaemonQuit 退出本机服务（停隧道 + 让 mynetd 自身退出/注销）。
	// 由组合根注入；托盘「退出应用」调用。nil 时端点回 503。
	DaemonQuit func() error
	// 会话落盘 / 设备指纹（组合根注入，避免 localapi import mynet —— B2）
	SaveLoginSession       func(sess LoginSession) error
	DeviceFingerprint      func() string
	MachineID              func() string
	PrepareSeparateMachine func() (string, func() error, error)
	// sessions R5-1 多节点并行会话
	sessions *SessionTable
	// OnResult E-4：执行结果回调（经 WS 上报）
	OnResult func(id string, ok bool, message, source string)
	// UTCStatus / UTCSetEnabled 本机 UTC 加速开关与配对状态（组合根注入，localapi 不 import mynet —— B2）
	UTCAction        func(context.Context, provision.Action) (provision.Outcome, error)
	UTCStatus        func() UTCLocalStatus
	UTCSetEnabled    func(enabled bool) (UTCLocalStatus, error)
	UTCSync          func(req UTCSyncRequest) (UTCLocalStatus, error)
	UTCEnrollCSR     func(nodeID string) (string, error)
	UTCEnrollInstall func(req UTCEnrollInstallRequest) (UTCLocalStatus, error)
	// UTCPairs / UTCPairIntent per-peer TCP intent（本地发起、云端授权）：
	// 本地只记录意愿与云端回执，执行仍以 gnb utc-v2 投影为准。
	UTCPairs      func() ([]UTCPairState, error)
	UTCPairIntent func(peerID uint64, on bool) (UTCLocalStatus, error)
	// UTCPairResult 云端写回结果（pending/rejected），由 GUI 在云端调用后回写本地。
	UTCPairResult func(peerID uint64, result, reason string) error
	// UTCRelayStatus / UTCRelaySetEnabled / UTCRelayConfigure 本机个人 UTC 加密中转（utc-edge）托管接口（组合根注入）
	UTCRelayStatus     func() UTCRelayLocalStatus
	UTCRelaySetEnabled func(enabled bool) (UTCRelayLocalStatus, error)
	UTCRelayConfigure  func(req UTCRelayConfigRequest) (UTCRelayLocalStatus, error)
	// GatewayStatus 返回与网关 WS 长连接的实时状态（组合根注入）。
	GatewayStatus func() map[string]any
	// RemoteMonitorGet / RemoteMonitorSet 读写本机是否接受云端远程监控与指令执行策略（B2：组合根注入）。
	RemoteMonitorGet func() bool
	RemoteMonitorSet func(enabled bool) error
	// UpgradeStatus / UpgradeCheck / UpgradeConfigure / UpgradeRun / UpgradeClientHello 静默安全升级状态、巡检、策略配置、执行与客户端版本握手（组合根注入）。
	UpgradeOperatorToken string
	DesktopConfirm       func(context.Context, string) error
	UpgradeExecuteV2     func(ctx context.Context, action string, req upgradeprotocol.ExecuteRequest) (any, error)
	UpgradeStatusV2      func(ctx context.Context) (any, bool, error)
	planPreview          upgradePlanPreview
	UpgradePlan          func(channel, product string) (any, error)
	UpgradeStatus        func() UpgradeStatusResponse
	UpgradeCheck         func() (UpgradeStatusResponse, error)
	UpgradeConfigure     func(patch UpgradeConfigPatch) (UpgradeStatusResponse, error)
	UpgradeRun           func(channel, component string) (UpgradeStatusResponse, error)
	UpgradeClientHello   func(req UpgradeClientHelloRequest) (UpgradeStatusResponse, error)
	// AIProxyTransport 可注入的 HTTP Transport（供 /api/v1/ai/proxy 单元测试使用）。
	AIProxyTransport http.RoundTripper
	// limiter 本地限流器（保护 /mcp 与 /api/v1/ai/proxy 防暴力访问与死循环）。
	limiter *slidingWindowLimiter
	// AS04 可信确认与操作生命周期状态
	assistantOps     *assistantOperationManager
	assistantToken   string // Provisioned out of band by the trusted host. Never sent to browsers.
	localAuthRevoked bool
	// AuthorizeAction 可选授权校验钩子（执行前重新鉴权；nil 时走默认本机鉴权与撤权表）。
	AuthorizeAction func(ctx ActionAuthContext) error
	// nowFunc 可选时钟钩子（测试过期场景用；nil 时使用 time.Now）。
	nowFunc func() time.Time
}

func NewServer(cfg Config) *Server {
	if cfg.Listen == "" {
		cfg.Listen = DefaultListen
	}
	s := &Server{
		cfg:          cfg,
		tok:          cfg.Token,
		mux:          http.NewServeMux(),
		sessions:     NewSessionTable(),
		Ops:          defaultExecMynet,
		assistantOps: newAssistantOperationManager(),
	}
	s.routes()
	return s
}

func (s *Server) routes() {
	s.mux.HandleFunc("/", s.handleIndex)
	s.mux.HandleFunc("/api/v1/status", s.handleStatus)
	s.mux.HandleFunc("/api/v1/system.json", s.handleSystemJSON)
	s.mux.HandleFunc("/api/v1/logs", s.handleLogs)
	s.mux.HandleFunc("/api/v1/metrics", s.handleMetrics)
	s.mux.HandleFunc("/api/v1/command", s.handleCommand)
	s.mux.HandleFunc("/api/v1/command-result", s.handleCommandResult)                   // E-4
	s.mux.HandleFunc("/api/v1/nodes/switch", s.withConfigMutation(s.handleNodesSwitch)) // D-10 / R5-1 焦点切换
	s.mux.HandleFunc("/api/v1/nodes", s.handleNodesList)                                // R5-1 并行会话
	s.mux.HandleFunc("/api/v1/relay", s.handleRelay)                                    // GUI→mynetd→gateway→后端平台面
	s.mux.HandleFunc("/api/v1/ai/proxy", s.handleAIProxy)                               // 本机 BYO AI 防 CORS 流式转发
	s.mux.HandleFunc("/api/v1/policy/remote-monitor", s.handleRemoteMonitor)            // 远程监控与指令执行策略开关
	s.mux.HandleFunc("/api/v1/config/gateway/recovery", s.withConfigMutation(recoveryHandler(http.DefaultTransport)))
	s.mux.HandleFunc("/api/v1/config/gateway/preflight", s.handleGatewayPreflight)
	s.mux.HandleFunc("/api/v1/config/gateway", s.withConfigMutation(s.handleConfigGateway))
	s.mux.HandleFunc("/gui/", s.handleGUI) // mynet_gui 控制台（API 走 relay）
	// 向导端点是 **API 不是 UI**，不随 embed 构建标签开合：
	// 没有内嵌 webui 的构建（D-11 的 OpenWrt 形态）照样要能被 LuCI/脚本调用。
	s.mux.HandleFunc("/api/v1/runtime/events", getOnly(s.streamRuntime))
	s.mux.HandleFunc("/api/v1/runtime/revision", getOnly(s.runtimeRevision))
	s.registerWizardRoutes()
	s.registerXfer()
	s.registerConfigRoutes()
	s.registerProxyRoutes()
	s.registerAccelerationRoutes()
	s.registerUTCRoutes()
	s.registerUTCRelayRoutes()
	s.registerKBRoutes() // tips-kb 知识库只读透出（/api/v1/kb/tips-kb.json）
	s.mux.HandleFunc("/api/v1/remote-mcp", s.remoteBridge)
	s.registerMCPRoutes()                // 本机 MCP Streamable HTTP（/mcp，复用现有 Web 监听并下沉 BYO 本机工具）
	s.registerAssistantOperationRoutes() // AS04 可信确认与操作执行面（/api/v1/assistant/operations/*）
	s.registerShareRoutes()              // M3：本机共享文件夹配置/启停/挂载
	s.registerRemoteDesktopRoutes()      // M4：本机远程桌面状态/临时放行/原生拉起
	s.registerUpgradeRoutes()            // M2：全组件静默安全升级状态/巡检/策略配置
	s.registerUIModeRoutes()             // 托盘 ↔ GUI 模式同步（极速模式 vs 专家模式）
	// 退出不占 configMutation：用户要关应用时必须能出去，不能被在途配置操作 409。
	s.mux.HandleFunc("/api/v1/daemon/quit", s.handleDaemonQuit)
	if hasWebUI {
		uiFiles := http.StripPrefix("/ui/", http.FileServer(http.FS(webUIFS())))
		s.mux.Handle("/ui/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// WebUI is embedded in the daemon; never let an older index/script stay cached after an upgrade.
			w.Header().Set("Cache-Control", "no-store, max-age=0")
			uiFiles.ServeHTTP(w, r)
		}))
	}
}

// handleNodesList R5-1：并行会话表
func (s *Server) handleNodesList(w http.ResponseWriter, r *http.Request) {
	if s.sessions == nil {
		s.sessions = NewSessionTable()
	}
	writeJSON(w, 200, map[string]any{
		"success": true,
		"data": map[string]any{
			"focus":    s.sessions.Focused(),
			"parallel": s.sessions.ParallelCount(),
			"nodes":    s.sessions.List(),
		},
	})
}

// handleNodesSwitch D-10/R5-1：切换 UI **焦点**；并行会话不互踢。
//
// Deprecated: 仅切换会话展示焦点，不执行真实节点切换。真实节点切换请调用
// POST /api/v1/config/active。
func (s *Server) handleNodesSwitch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]any{"success": false, "message": "POST only"})
		return
	}
	var body struct {
		NodeID string `json:"node_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.NodeID == "" {
		writeJSON(w, 400, map[string]any{"success": false, "message": "node_id required"})
		return
	}
	if s.sessions == nil {
		s.sessions = NewSessionTable()
	}
	s.sessions.Attach(body.NodeID, "")
	ok := s.sessions.Focus(body.NodeID)
	w.Header().Set("Deprecation", "true")
	writeJSON(w, 200, map[string]any{
		"success": ok,
		"data": map[string]any{
			"focus":       s.sessions.Focused(),
			"parallel":    s.sessions.ParallelCount(),
			"switched":    body.NodeID,
			"deprecated":  true,
			"scope":       "ui_focus_only",
			"replacement": "/api/v1/config/active",
		},
	})
}

// Start 监听（:0 时由内核分配端口）
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	return s.ServeListener(ln)
}

// ServeListener takes ownership of a host-provided listener on a fresh server.
// It applies exactly the same security middleware as Start.
func (s *Server) ServeListener(ln net.Listener) error {
	if ln == nil || s.ln != nil {
		return os.ErrInvalid
	}
	s.ln = ln
	s.startNetworkMonitor()
	s.srv = &http.Server{Handler: s.withAccessLog(s.withSecurity(s.mux))}
	// Count the accept loop as well as its connections. Serve reports
	// StateNew before returning, so the count cannot reach zero while
	// an accepted connection is still waiting to be registered.
	s.drained = make(chan struct{})
	var live atomic.Int64
	live.Store(1)
	done := func() {
		if live.Add(-1) == 0 {
			close(s.drained)
		}
	}
	s.srv.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			live.Add(1)
		case http.StateClosed, http.StateHijacked:
			done()
		}
	}
	go func() {
		defer done()
		_ = s.srv.Serve(ln)
	}()
	return nil
}

// ListenerFile duplicates the listening descriptor. The caller owns the copy.
func (s *Server) ListenerFile() (*os.File, error) {
	tcp, ok := s.ln.(*net.TCPListener)
	if !ok {
		return nil, os.ErrInvalid
	}
	return tcp.File()
}

// Drain stops accepting before ownership passes to another host, giving
// already accepted requests a bounded opportunity to finish.
func (s *Server) Drain(ctx context.Context) error {
	if s.srv == nil {
		return os.ErrInvalid
	}
	// Shutdown sets inShutdown before closing the listener. net/http then
	// discards even a complete first request if readRequest returns after
	// that point. Close only our listener copy; the successor owns a dup.
	s.events.close()
	defer s.network.close()
	_ = s.ln.Close()
	s.srv.SetKeepAlivesEnabled(false)
	select {
	case <-s.drained:
		return nil
	case <-ctx.Done():
		_ = s.srv.Close()
		return ctx.Err()
	}
}

func (s *Server) Addr() string {
	if s.ln == nil {
		return s.cfg.Listen
	}
	return s.ln.Addr().String()
}

func (s *Server) Close() error {
	s.events.close()
	s.xfer.close()
	s.network.close()
	if s.srv != nil {
		return s.srv.Close()
	}
	return nil
}

// withAccessLog —— 本机 API 访问日志（组件 localapi）。
//
// 只记 method/path/status/duration，**不记 body / Authorization / Cookie**。
// 静态资源（/ui/ /gui/）降噪为 debug，命令与配置面记 info。
func (s *Server) withAccessLog(next http.Handler) http.Handler {
	log := logger.Comp("localapi")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(sw, r)
		dur := time.Since(start)
		path := r.URL.Path
		if q := r.URL.RawQuery; q != "" && strings.HasPrefix(path, "/api/v1/relay") {
			// relay 的 path 参数是业务路径，值得记；其余 query 不记（可能带 token）
			if p := r.URL.Query().Get("path"); p != "" {
				path += "?path=" + p
			}
		}
		static := strings.HasPrefix(path, "/ui/") || strings.HasPrefix(path, "/gui/")
		if static {
			log.Debug("http", "method", r.Method, "path", path, "status", sw.status, "ms", dur.Milliseconds())
			return
		}
		lvl := "INFO"
		if sw.status >= 500 {
			lvl = "ERROR"
		} else if sw.status >= 400 {
			lvl = "WARN"
		}
		logger.Event("localapi", lvl, "http",
			"method", r.Method, "path", path, "status", sw.status, "ms", dur.Milliseconds())
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// Hijack / Flush 透传：包装 ResponseWriter 时不能吞掉底层能力，
// 否则将来若要升级连接会得到 501 Not Implemented。
func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, http.ErrNotSupported
}

// Flush 透传，便于 SSE/流式响应。
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// withSecurity — D-2 Origin/Host 校验 + D-1 cookie 种入
func (s *Server) withSecurity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.checkHost(r) {
			http.Error(w, `{"success":false,"message":"invalid host"}`, http.StatusForbidden)
			return
		}
		if !s.checkOrigin(r) {
			http.Error(w, `{"success":false,"message":"invalid origin"}`, http.StatusForbidden)
			return
		}
		// MCP 与系统浏览器回调不需要本机管理凭据。
		if r.URL.Path != "/mcp" && r.URL.Path != "/api/v1/utc/actions" && !strings.HasPrefix(r.URL.Path, "/oauth/") {
			s.ensureToken(w, r)
		}
		next.ServeHTTP(w, r)
	})
}

// checkHost 防 DNS rebinding：Host 必须是回环或显式白名单。
func (s *Server) checkHost(r *http.Request) bool {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(host)
	switch host {
	case "localhost", "127.0.0.1", "::1", "[::1]":
		return true
	}
	for _, a := range s.cfg.AllowedHosts {
		if strings.EqualFold(a, host) {
			return true
		}
	}
	return false
}

// checkOrigin：有 Origin 头时必须与 Host 同源且是回环；无 Origin（curl/本机工具）放行。
func (s *Server) checkOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	// 允许 http://127.0.0.1:8096 / http://localhost:8096 等同源
	if strings.HasPrefix(origin, "http://127.0.0.1") ||
		strings.HasPrefix(origin, "http://localhost") ||
		strings.HasPrefix(origin, "http://[::1]") {
		return true
	}
	for _, a := range s.cfg.AllowedHosts {
		if a != "" && strings.Contains(strings.ToLower(origin), strings.ToLower(a)) {
			return true
		}
	}
	return false
}

// ensureToken 首次 GET / 种 HttpOnly+SameSite=Strict cookie（D-1）
func (s *Server) ensureToken(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()

	if s.tok == "" {
		s.tok = newToken()
	}
	tok := s.tok
	s.mu.Unlock()

	if c, err := r.Cookie(AuthCookieName); err == nil && c.Value == tok {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     AuthCookieName,
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   false, // 仅回环 http
		MaxAge:   0,     // 会话 cookie
	})
}

func newToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Token 供调试/测试读取
func (s *Server) Token() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tok
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	// 浏览器要的是面板，不是 JSON 壳：优先直进融合后的 /gui/。
	// /ui/ 只保留为离线兜底（其 index 也会跳 /gui/）。
	// API 探针用 Accept: application/json 或直接打 /api/v1/status。
	accept := r.Header.Get("Accept")
	if hasWebUI && strings.Contains(accept, "text/html") {
		target := "/ui/"
		if hasEmbeddedGUI() || hasManagedGUI() {
			target = "/gui/"
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	writeJSON(w, 200, map[string]any{
		"success": true,
		"data": map[string]any{
			"name":    "mynetd",
			"local":   s.Addr(),
			"time":    time.Now().UTC(),
			"has_web": hasWebUI,
		},
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	data := map[string]any{
		"daemon":        "mynetd",
		"version":       utils.AppVersion,
		"release_build": utils.ReleaseBuild,
		"listen":        s.Addr(),
		"role":          "transport-only",
	}
	if s.GatewayStatus != nil {
		data["gateway"] = s.GatewayStatus()
	} else {
		data["gateway"] = nodes.BuildGatewayStatus(nodes.GatewayStatusSnapshot{
			Connected: false,
			Gateway:   firstGateway(),
		})
	}
	writeJSON(w, 200, map[string]any{
		"success": true,
		"data":    data,
	})
}
