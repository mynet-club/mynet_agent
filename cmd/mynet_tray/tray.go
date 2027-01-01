package main

// 托盘菜单与事件循环。
//
// 菜单面（P4 收敛后）：
//
//	状态：<状态一言之>       ← 只读，显示状态机
//	连接隧道 / 断开隧道      ← **同一项**，文案与可点性都出自 FSM（CanStart/CanStop/Busy）
//	复制虚拟 IP              ← 只在 overlay_ip 合法时出现
//	打开面板                 ← 本机 WebUI 概览（/ui/）
//	查看诊断                 ← 同一个 WebUI 的 #diag 页（诊断与日志）
//	登录时启动 ✓
//	退出托盘
//
// 配置的导入/导出**不在托盘**：备份走 WebUI（浏览器写自己的下载目录，
// 不需要托盘以登录用户身份去碰 root 的系统级 home）。裁决与理由见
// docs/TRAY_T0_BASELINE.md §6 D13。
//
// SSE 通知触发本机探针，结果喂给 FSM；FSM 发出的 Action 再去打
// mynetd 的 command 面（启停隧道）。「退出应用」会停隧道并退出 mynetd
// （2026-10-28 用户裁定）。
// UI 不自己判状态（判据只在 fsm.go）。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"fyne.io/systray"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

const (
	reconnectInterval = 2 * time.Second
	startWait         = 20 * time.Second
	stopWait          = 10 * time.Second
	// cmdTimeout 必须**长于** daemon 侧的执行上限（localapi 给执行器 60s ctx）。
	// 客户端先放弃而服务端还在跑，会让托盘状态与真实结果脱节；
	// 且「客户端超时」不等于「服务端已取消」，不能据此重试。
	cmdTimeout = 90 * time.Second
	// maxCmdBody 成功分支同样有界读取（旧版只在错误分支限 200B）。
	maxCmdBody = 1 << 20
	noticeTTL  = 6 * time.Second
)

// 本机 API 的写面。**信封不同**，不能共用一套解析：
//
//	commandPath → {success, data:{argv,stdout,stderr,bin}}（handlers.go:164）
//	connectPath → 顶层 {success, stage, message, retryable, code?, need_login?}
//	                                              （connect_api.go:39-121）
//
// 托盘只用 commandPath。connectPath 是**接入编排**（会走云端 keys sync /
// config pull），属于配置向导，不是启停——见 startTunnel 的注释。
const (
	commandPath = "/api/v1/command"
	connectPath = "/api/v1/config/connect"
)

// msgUnparsable 响应不可解析时的兜底。不含 body 原文（D7）。
const msgUnparsable = "本机服务返回了不可识别的响应"

// autoTitleUnknown 自启状态查不到时的菜单文案。
// 不用「登录时启动」（未勾选）代替 —— 那会被读成「已关闭」，是个未经
// 验证的结论（D10）。
//
// 用「登录时」而不是「开机」：我们登记的是 LaunchAgent / HKCU·HKLM 的 Run，
// 都在**用户登录**时触发，不是引导时（P4 文案明确）。
const autoTitleUnknown = "登录时启动（状态未知）"

// errInProgress 409：daemon 的 configMutation 锁已被占（connect_api.go:10-23）。
// 服务端给 retryable=true + Retry-After: 2，但托盘**不自动重试** ——
// 用户没要求的启停别替他做，尤其连接是有副作用的写操作。
var errInProgress = errors.New("已有操作正在进行，请稍后再试")

// App 把 FSM + 探针 + 本机 API 客户端 + 菜单绑在一起。
//
// 并发模型：多个 goroutine 同时活着（bootSequence、SSE loop、clickLoop、
// 以及每次启停派生的 worker），它们共写 fsm / deadline / lastOneLine。
// 一把 mu 把这块状态收拢，配两条纪律：
//
//   - **绝不持锁做网络 / CLI / 文件对话框**：探针、startTunnel、saveIntent
//     全在锁外，否则一次 90s 的命令超时能把整个托盘冻住；
//   - **锁内算快照、锁外推 systray**：原生调用在 darwin 是 cgo，会派发到主线程，
//     不能压在状态锁里；顺序由 renderSeq/pushedSeq 保证「新快照不被旧的覆盖」。
//
// mu 不可重入 —— 任何持锁路径都不得调 render()/refreshOnce()。
type App struct {
	fsm  *FSM
	prob Prober
	base string // 面板 URL 的 host:port
	hc   *http.Client

	mStatus  *systray.MenuItem
	mPeers   *systray.MenuItem
	mTraffic *systray.MenuItem
	// mToggle 连接/断开合并成一项（P4）：两项时用户要先读状态行才知道该点哪个，
	// 而且启停过渡期两项都灰着，菜单看起来像坏了。
	mToggle        *systray.MenuItem
	mRefreshRoutes *systray.MenuItem
	mCopyIP        *systray.MenuItem
	// 加速子菜单：开启加速（dns-hook）/ 快速切换加速设备 / DNS 状态 / 管理域名（→ 面板）。
	// 域名白名单在 WebUI 管理（支持 `*.example.com` 通配）；托盘只负责开关、快速切换权威加速设备与入口。
	mAccel            *systray.MenuItem
	mAccelOn          *systray.MenuItem
	mAccelSwitch      *systray.MenuItem
	mAccelSwitchEmpty *systray.MenuItem
	mAccelDeviceSlots []*systray.MenuItem
	mAccelDNS         *systray.MenuItem
	mAccelDom         *systray.MenuItem
	mAccelNode        *systray.MenuItem
	mPanel            *systray.MenuItem
	mCloudNodes       *systray.MenuItem
	mDiag             *systray.MenuItem
	mUIMode           *systray.MenuItem
	mAuto             *systray.MenuItem
	mQuit             *systray.MenuItem

	autoStart   AutoStarter
	startDaemon func()

	mu sync.Mutex // 保护下面这些字段（以及 FSM 内部状态）
	// deadline Starting/Stopping 的超时判据。
	deadline time.Time
	// lastOneLine 最近一次探针拿到的 node-status one_line。
	// ⚠️ daemon 原文，**未经清洗**；只有渲染路径消费它，且必须过 safeText（D8/D20）。
	lastOneLine string
	// lastPeersLine / lastTrafficLine 最近一次探针计算出的只读详情行。
	lastPeersLine   string
	lastTrafficLine string
	// overlayIP 最近一次探针拿到的虚拟 IP，**已过 validOverlayIP**：
	// 空串就是「没有/不合法」，菜单项直接隐藏。存校验后的值而不是 wire 原值，
	// 是为了让「显示」和「复制」用同一份判据 —— 否则会出现菜单挂着 IP、
	// 点了却报非法。
	overlayIP string
	// opSeq 单调递增的操作序号。worker 回来时先核对它是否仍是最新，
	// 不是就**整个丢弃**自己的结果 —— 否则一次迟到的「连接成功」会把用户
	// 已经切到「断开」的 deadline 重写成 startWait，把旧操作复活。
	opSeq uint64
	// noticeText / noticeUntil 一次性提示（自启切换结果、意图保存失败等）。
	//
	// **不直接 SetTooltip**：tooltip 会被新快照重画，直接写会立刻被冲掉，
	// 用户点了却什么都看不到（P3:114「点击失败可见」）。存进状态、由渲染路径
	// 带上、到点自动消失，才留得住。
	noticeText               string
	noticeUntil              time.Time
	accelInterrupted         bool
	modeMu, accelMu, probeMu sync.Mutex
	stopEvents               context.CancelFunc
	uiMode                   string
	cloudLoggedIn            bool
	accelActiveExitID        string
	accelCapabilityBlocked   string
	accelDevices             []trayAccelDevice
	// Accessed only under accelMu. Runtime events change the selected exit,
	// not the cloud device directory.
	accelDirectory struct {
		session string
		until   time.Time
		devices []trayAccelDevice
		blocked string
		ok      bool
	}
	// autoTitle 「登录时启动」菜单项的真实文案，由 syncAutoMenu 解析后写入。
	// 存起来而不是渲染时现查：AutoStarter 会 shell out（launchctl / 注册表），
	// 不能压在 mu 里。
	autoTitle string
	// renderSeq 快照序号；pushedSeq 记录已推给 systray 的最新序号。
	renderSeq uint64

	renderMu  sync.Mutex // 只保护 systray 推送，锁序恒为 mu → renderMu
	pushedSeq uint64
	// pushedIcon 已推给 systray 的图标态；iconUnset = 还没推过。
	pushedIcon iconKind
	// pushedCopyIP 已推给 systray 的虚拟 IP；"" = 当前是隐藏态。
	// 零值刚好就是 onReady 里的初始事实（菜单项建出来就 Hide），不需要哨兵。
	pushedCopyIP  string
	pushedPeers   string
	pushedTraffic string
	pushedUIMode  string

	// renderFn 渲染出口替身；nil = 生产路径 snapshot + push。
	// 存在的唯一理由是 systray 的 darwin 腿为无条件 cgo 调用
	// （SetTooltip / addOrUpdateMenuItem 不判事件循环是否已起），
	// 没有 systray.Run 就进不去 —— 换掉渲染出口，App 的逻辑才可测。
	renderFn func()

	// clipFn 剪贴板出口替身；nil = 生产路径 platformClipboard。
	// 同样是可测性接缝：测试不该往开发机的真实剪贴板里写东西，
	// 也不能因为 CI 上没有 pbcopy 就跳过「复制失败要上屏」这条分支。
	clipFn func(string) error
}

// view 一次渲染所需的一致快照。在 mu 内算好，锁外推给 systray。
type view struct {
	seq            uint64
	title, tooltip string
	peersLine      string
	trafficLine    string
	toggleTitle    string
	toggleEnabled  bool
	refreshEnabled bool
	overlayIP      string // 空 = 隐藏「复制虚拟 IP」
	autoTitle      string
	uiMode         string
	icon           iconKind
}

func NewApp(prob Prober, base string) *App {
	return &App{
		fsm:         NewFSM(),
		prob:        prob,
		base:        base,
		hc:          &http.Client{Timeout: cmdTimeout},
		pushedIcon:  iconUnset,
		autoStart:   NewAutoStarter(),
		startDaemon: ensureDaemon,
	}
}

// Run 阻塞直到退出。onReady 里搭菜单。
func (a *App) Run() {
	systray.Run(a.onReady, a.onExit)
}

func (a *App) onReady() {
	// 只用 icon，不 SetTitle —— macOS 菜单栏上的标题文字很占地方。
	// 首帧按当前状态推一次并记进 pushedIcon：Run 起到第一次 render 之间
	// 若没图标，菜单栏会空一格；之后图标只随状态变化推（acceptIcon）。
	k := iconKindFor(a.fsm.State())
	a.pushedIcon = k
	systray.SetTemplateIcon(trayIconBytes(k, true), trayIconBytes(k, false))
	systray.SetTooltip("MyNet Agent")

	// 冷启动还没探过，不能先断言「已停止」—— 那等于说「服务在跑、只是隧道没连」，
	// 是个未经验证的结论（服务可能根本没装）。bootSequence 的第一次探针会立刻替换。
	a.mStatus = systray.AddMenuItem("状态：正在检查…", "")
	a.mStatus.Disable()
	a.mPeers = systray.AddMenuItem("", "本机网卡与对端直连/中继统计")
	a.mPeers.Disable()
	a.mPeers.Hide()
	a.mTraffic = systray.AddMenuItem("", "隧道累计收发流量与运行时长")
	a.mTraffic.Disable()
	a.mTraffic.Hide()
	systray.AddSeparator()

	// tooltip 不能写「拉起/停掉 mynetd」：托盘只控隧道，mynetd 由系统服务常驻。
	// Controller 死件撤回后（D15）这句更是彻底的假话。
	// 初值按 FSM 当前态算（此刻是 SvcDown ⇒ 禁用），bootSequence 第一次探针后替换。
	t0, en0 := toggleFor(a.fsm.State(), a.fsm.CanStart(), a.fsm.CanStop(), a.fsm.Busy())
	a.mToggle = systray.AddMenuItem(t0, "只控隧道：不启停本机服务，也不退出托盘")
	if !en0 {
		a.mToggle.Disable()
	}
	a.mRefreshRoutes = systray.AddMenuItem("刷新路由", "重新下发本机隧道路由表")
	a.mRefreshRoutes.Disable()

	// overlay_ip 要等第一次探针，所以初始就是隐藏的；缺失/非法一直隐藏。
	a.mCopyIP = systray.AddMenuItem("复制虚拟 IP", "")
	a.mCopyIP.Hide()
	systray.AddSeparator()

	a.mPanel = systray.AddMenuItem("打开面板", "本机 WebUI：概览、节点配置与路由")
	a.mCloudNodes = systray.AddMenuItem("我的设备", "查看云端名下全部节点与在线状态")
	// 诊断是**真实存在的深链**（WebUI 自带 hash 路由，#diag = 诊断与日志页），
	// 不是新造的页面；见 DiagURL 的注释。
	a.mDiag = systray.AddMenuItem("查看诊断", "打开面板的「诊断与日志」页")

	// 加速：dns-hook 开关 + 快速切换加速设备 + DNS 状态 + 管理域名入口。
	// 域名编辑在 WebUI（支持 *.example.com）；托盘不收集域名文本（systray 无输入框）。
	a.mAccel = systray.AddMenuItem("AI 加速", "AI 加速：本地 DNS 接管 + 域名白名单加速")
	a.mAccelOn = a.mAccel.AddSubMenuItem("开启加速", "启动 dns-hook：接管本机 DNS，白名单域名解析后走隧道加速")
	a.mAccelSwitch = a.mAccel.AddSubMenuItem("切换加速设备", "从云端权威可用加速设备列表快速切换")
	a.mAccelSwitchEmpty = a.mAccelSwitch.AddSubMenuItem("请先登录云端账号", "登录后可查看并切换可用加速设备")
	a.mAccelSwitchEmpty.Disable()
	a.mAccelDeviceSlots = make([]*systray.MenuItem, maxTrayAccelDevices)
	for i := 0; i < maxTrayAccelDevices; i++ {
		slot := a.mAccelSwitch.AddSubMenuItem("", "切换首选加速设备")
		slot.Hide()
		a.mAccelDeviceSlots[i] = slot
	}
	a.mAccelNode = a.mAccel.AddSubMenuItem("加速设备：—", "当前可达顺位（驱动探活）")
	a.mAccelNode.Disable()
	a.mAccelDNS = a.mAccel.AddSubMenuItem("DNS：—", "当前 DNS 加速状态")
	a.mAccelDNS.Disable()
	a.mAccelDom = a.mAccel.AddSubMenuItem("管理域名", "打开面板「AI 加速」编辑域名白名单（支持 *.example.com）")

	// 初值不写「登录时启动」：此刻还没查过真实状态，未勾选会被读成「已关闭」，
	// 是个未经验证的结论（D10）。bootSequence 的 syncAutoMenu 会立刻替换。
	initLayout := menuLayoutForUIMode(uiModeLite)
	a.mUIMode = systray.AddMenuItem(initLayout.ModeSwitchTitle, initLayout.ModeSwitchTooltip)
	a.mAuto = systray.AddMenuItem(autoTitleUnknown, "登录后自动拉起托盘")
	systray.AddSeparator()
	// 「退出应用」= 断隧道 + 停本机服务（2026-10-28 用户裁定：普通用户退出=退出应用）。
	systray.AddMenuItem("MyNet · "+releaseBuild, "发行构建号").Disable()
	a.mQuit = systray.AddMenuItem("退出应用", "断开隧道并退出本机服务（mynetd）")
	a.applyUIModeMenu(initLayout)

	// 启动序：先 mynetd（本机 API），再按上次意图决定是否起节点
	go a.bootSequence()

	ctx, cancel := context.WithCancel(context.Background())
	a.stopEvents = cancel
	go a.loop(ctx)
	go a.clickLoop()
}

// bootSequence 托盘冷启动：
//
//	先确保本机 API 在；不在则尝试拉起 mynetd。
//	隧道是否起，看上次意图；启停一律经本机 API。
//
// 产品语义（2026-10-28）：退出应用 = 停隧道 + 停 mynetd；再打开应恢复服务。
func (a *App) bootSequence() {
	p, _ := a.prob.Probe()
	if !p.Up {
		// 服务没在跑（可能被上一次「退出应用」停掉）→ 尝试拉起。
		a.startDaemon()
		p, _ = a.prob.Probe()
	}
	// 服务没在跑不单独写文案：下面的 fsm.On(eventFromProbe(p)) 会落 msgSvcDown。
	// 两处各写一句必然漂（§3「同义文案多份」）。
	intent := loadIntent()

	a.mu.Lock()
	a.lastOneLine = p.OneLine
	a.lastPeersLine = peersMenuLine(p)
	a.lastTrafficLine = trafficMenuLine(p)
	a.overlayIP = validOverlayIP(p.OverlayIP)
	a.fsm.On(eventFromProbe(p))
	// 意图恢复只在「现在确实能起」时发：节点已在跑就别再打一次 connect。
	// 旧版无条件发 —— 既多发一次有副作用的写操作，又不进 Starting，
	// 用户在菜单上看不到任何进度。
	var seq uint64
	doStart := false
	if intent.WantNode && p.Up && p.Valid && a.fsm.CanStart() {
		if _, act, _ := a.fsm.On(EvStart); act == ActionDoStart {
			seq = a.nextOpLocked()
			doStart = true
		}
	}
	a.mu.Unlock()

	if doStart {
		go a.runStart(seq)
	}
	a.refreshOnce()
	// 自启状态在冷启动时解析一次：菜单初值是「状态未知」，不该一直挂着。
	a.syncAutoMenu()
}

// startTunnel 连接隧道 —— 发 `service start`，与 stopTunnel 对称。
//
// ⚠️ 这里刻意**不打** /api/v1/config/connect。那个端点是「接入编排」
// （config keys ensure → keys sync --connect → config pull → apply --active →
// service start → apply --auto），每一步都要过云端鉴权。把日常启停挂在它上面，
// 等于让「点一下连接」依赖 access token 是否新鲜：实测 access token 过期后
// `config keys sync --connect` 直接 HTTP 401，托盘连不上，而同一台机器上
// WebUI 的「启动」按钮（就是 service start）照常可用 —— 用户看到的就是
// 「托盘坏了、面板好的」。托盘的分工是**启停本机隧道**，接入/同步属于配置向导。
//
// 关于 D19 那条教训：旧版发 `apply --active`，而它只做投影、不起隧道进程，
// 所以「连接」从来没连接过。`service start` 才是启动点 —— cmdService 在没有
// 驱动名时从 bundle 解析 driver，内部还包含 RequireLocalIdentity、
// ApplyFromActive（运行投影）和 verifyTunAfterStart（TUN 验收），
// 所以托盘既不需要知道驱动类型，也不会在 tun 没起来时报「已连接」。
//
// want_running 记账由守护侧 command 面负责（handlers.go:63-73），
// 开机恢复照旧（cmd/mynetd/tunnel_restore.go）。
func (a *App) startTunnel() error {
	return a.postCommand("service", "start")
}

// stopTunnel 断开隧道 —— `service stop`，**不写死驱动名**（D14）。
//
// 驱动参数是可选的，CLI 会从 bundle 自己解析（cmd_apply.go:173-189）。
// 旧版写死 "gnb"：wireguard 节点上停的是没在跑的 gnb，wg 隧道原样留着，
// 而托盘会显示「已断开」。handlers.go:63-67 对 argv[2] 有长度守卫，
// 两元素 argv 不越界。
func (a *App) stopTunnel() error {
	return a.postCommand("service", "stop")
}

// postCommand 打 daemon 的 command 面（由 root 的 mynetd 执行**固定** argv）。
//
// argv 一律由托盘代码写死，绝不来自响应或用户输入（§5.2）。
func (a *App) postCommand(argv ...string) error {
	payload, err := json.Marshal(map[string]any{"argv": argv})
	if err != nil {
		return err
	}
	code, body, err := a.post(commandPath, payload)
	if err != nil {
		return err
	}
	if code == http.StatusConflict {
		return errInProgress
	}
	var env struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
	}
	if uerr := json.Unmarshal(body, &env); uerr != nil {
		return errors.New(msgUnparsable)
	}
	// D5：HTTP 200 + success:false 是**业务失败**。旧版只判 StatusCode>=300，
	// 于是「当前节点未获准使用出口代理」这类拒绝被当成成功，托盘报「已连接」。
	if !env.Success {
		return apiFailure(env.Message, "")
	}
	return nil
}

// post 发一次本机 API 请求，返回状态码与**有界**读取的 body。
func (a *App) post(path string, payload []byte) (int, []byte, error) {
	return a.doJSON(http.MethodPost, path, payload)
}

// doJSON 按指定方法发本机 API 请求。方法必须与 localapi 路由约定一致——
// /api/v1/acceleration 只收 GET|PUT，POST 会被 405 拒掉。
func (a *App) doJSON(method, path string, payload []byte) (int, []byte, error) {
	var rdr io.Reader
	if payload != nil {
		rdr = bytes.NewReader(payload)
	}
	req, err := http.NewRequest(method, "http://"+a.base+path, rdr)
	if err != nil {
		return 0, nil, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	// Origin 校验（安全红线：embed WebUI 必须校验 Origin/Host）。
	req.Header.Set("Origin", "http://"+a.base)
	resp, err := a.hc.Do(req)
	if err != nil {
		// 不拼底层 err（可能含 URL/地址）；这句是安全文案。
		return 0, nil, errors.New(msgSvcDown)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxCmdBody))
	return resp.StatusCode, body, nil
}

// apiFailure 把 daemon 的 message 变成可展示的安全文案。
//
// ⚠️ 不拼 HTTP body 原文、不拼 stderr、不拼路径（D7）。message 本身也必须
// 过清洗：connect_stage_failed 的实测取证表明它会带**未遮蔽**的私钥指纹与
// 绝对路径（daemon 的 redactSecrets 只认英文关键字，D20）。
func apiFailure(message, stage string) error {
	if msg := safeText(message, MaxMenuRunes*2); msg != "" {
		return errors.New(msg)
	}
	if stage != "" {
		return fmt.Errorf("操作在「%s」阶段失败", safeText(stage, MaxMenuRunes))
	}
	return errors.New("本机服务拒绝了该操作")
}

func (a *App) onExit() {
	if a.stopEvents != nil {
		a.stopEvents()
	}
	// 退出应用：停隧道 + 停 mynetd（幂等；菜单 Quit 也会走这里收尾）。
	a.shutdownApp()
}

// shutdownApp 断隧道并退出本机服务。可重入。
func (a *App) shutdownApp() {
	// 1) 隧道
	_ = a.stopTunnel()
	// 2) 本机服务（mynetd bootout + 自退）
	code, _, err := a.post("/api/v1/daemon/quit", []byte("{}"))
	if err != nil || code >= 400 {
		// 服务已不在时当作成功；其它错误只记菜单，不挡退出。
		if err == nil {
			_ = code
		}
	}
}

// ensureDaemon 本机 API 不在时尝试拉起 mynetd（上一次退出应用会停服务）。
//
// 例外备案（E12）：托盘直连平台服务管理器（launchctl/systemctl/init）——
// 这是**允许**的自举：mynetd 就是命令面/API 的宿主，它不在时没有任何命令面
// 可经；且动作只是「请平台管理器起它自己管理的单元」，持有者仍是平台服务
// 管理器（P1 规则②），未绕开编排（mynetd 起来后恢复隧道仍走 mynet service）。
func ensureDaemon() {
	name := "mynetd"
	switch runtime.GOOS {
	case "darwin":
		plist := "/Library/LaunchDaemons/" + utils.LaunchdLabelMynetd + ".plist"
		// 优先 kickstart（plist 仍在时有效）；失败再 bootstrap。
		_ = exec.Command("launchctl", "kickstart", "system/"+utils.LaunchdLabelMynetd).Run()
		if out, err := exec.Command("launchctl", "bootstrap", "system", plist).CombinedOutput(); err != nil {
			_ = out
			// 无 root 时用系统授权对话框（普通用户唯一可靠路径）。
			script := fmt.Sprintf(`do shell script "launchctl bootstrap system %s" with administrator privileges`, plist)
			_ = exec.Command("osascript", "-e", script).Run()
		}
	case "linux":
		_ = exec.Command("systemctl", "start", name).Run()
		// 无 systemd（OpenWrt）：尝试 init 脚本
		_ = exec.Command("/etc/init.d/mynetd", "start").Run()
	case "windows":
		_ = exec.Command("sc.exe", "start", name).Run()
	}
}

func (a *App) clickLoop() {
	// 测试可只构造部分菜单项；nil 的 ClickedCh 永不就绪，select 自然跳过。
	var accelOn, accelDom, refreshCh, cloudNodesCh, uiModeCh <-chan struct{}
	if a.mAccelOn != nil {
		accelOn = a.mAccelOn.ClickedCh
	}
	if a.mAccelDom != nil {
		accelDom = a.mAccelDom.ClickedCh
	}
	if a.mRefreshRoutes != nil {
		refreshCh = a.mRefreshRoutes.ClickedCh
	}
	if a.mCloudNodes != nil {
		cloudNodesCh = a.mCloudNodes.ClickedCh
	}
	if a.mUIMode != nil {
		uiModeCh = a.mUIMode.ClickedCh
	}
	for i, slot := range a.mAccelDeviceSlots {
		if slot == nil {
			continue
		}
		idx := i
		ch := slot.ClickedCh
		go func() {
			for range ch {
				a.selectAccelDevice(idx)
			}
		}()
	}
	for {
		select {
		case <-a.mToggle.ClickedCh:
			a.onUserToggle()
		case <-refreshCh:
			go a.onUserRefreshRoutes()
		case <-a.mCopyIP.ClickedCh:
			a.copyOverlayIP()
		case <-a.mPanel.ClickedCh:
			a.openPanel()
		case <-cloudNodesCh:
			a.openCloudNodes()
		case <-a.mDiag.ClickedCh:
			a.openDiag()
		case <-uiModeCh:
			go a.toggleUIMode()
		case <-a.mAuto.ClickedCh:
			a.toggleAutoStart()
		case <-accelOn:
			a.toggleAccel()
		case <-accelDom:
			a.openProxyPanel()
		case <-a.mQuit.ClickedCh:
			a.shutdownApp()
			systray.Quit()
			return
		}
	}
}

// nextOpLocked 领取一个新的操作序号，同时作废所有在途 worker 的结果。
// 调用方必须持 mu。
func (a *App) nextOpLocked() uint64 {
	a.opSeq++
	return a.opSeq
}

// applyOpResult 只有当 seq 仍是最新一次操作时才执行 fn。
//
// 迟到的 worker 结果必须**整个丢弃**：一次晚到的「连接成功」会把用户已经切到
// 「断开」的 deadline 重写成 startWait，把旧操作复活；一次晚到的报错会盖掉
// 新操作刚写下的原因。fn 在锁内跑，因此只许写状态，不得碰网络/CLI/systray。
func (a *App) applyOpResult(seq uint64, fn func()) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if seq != a.opSeq {
		return false
	}
	fn()
	return true
}

// failOp worker 的失败/panic 出口，同样过序号核对。
func (a *App) failOp(seq uint64, ev Event, format string, args ...any) {
	msg := safeText(fmt.Sprintf(format, args...), MaxMenuRunes*2)
	if !a.applyOpResult(seq, func() {
		a.fsm.lastErr = msg
		a.fsm.On(ev)
	}) {
		return
	}
	a.render()
}

// onUserToggle 合并后连接/断开项的唯一点击入口。
//
// 判据必须和 snapshot 给菜单的那份**同源**（都出自 FSM 的 CanStart/CanStop/Busy），
// 否则会出现「菜单写着断开、点了却去连接」。Busy 时菜单是禁用的，但点击
// channel 仍可能被投递（合成事件 / 用户狂点），这里再挡一道：进度期间绝不
// 重复发有副作用的写操作。
//
// 释锁后再调 onUserStart/onUserStop 是有意的：两者各自在锁内复检 CanStart/
// CanStop，状态若在窗口里变了就自然变成 no-op，不会发错命令。
func (a *App) onUserToggle() {
	a.mu.Lock()
	busy := a.fsm.Busy()
	canStart := a.fsm.CanStart()
	a.mu.Unlock()

	switch {
	case busy:
		return
	case canStart:
		a.onUserStart()
	default:
		a.onUserStop()
	}
}

func (a *App) onUserStart() {
	a.mu.Lock()
	if !a.fsm.CanStart() {
		a.mu.Unlock()
		return
	}
	_, act, _ := a.fsm.On(EvStart)
	var seq uint64
	do := act == ActionDoStart
	if do {
		seq = a.nextOpLocked()
	}
	a.mu.Unlock()

	if do {
		// 记住「用户要节点在跑」。文件写也在锁外 —— 磁盘 IO 不压状态锁。
		// 旧版 `_ =` 把错误丢掉，于是「记住意图」在只读目录下静默失效（D9）。
		if err := saveIntent(trayIntent{WantNode: true}); err != nil {
			a.notice("意图保存失败：重启托盘后不会自动恢复连接")
		}
		go a.runStart(seq)
	}
	a.render()
}

// runStart 连接 worker：网络调用在锁外，回来后过 applyOpResult 核对序号。
func (a *App) runStart(seq uint64) {
	defer func() {
		if r := recover(); r != nil {
			a.failOp(seq, EvStartFailed, "连接异常: %v", r)
		}
	}()
	// 服务不可用时 startTunnel 自己会失败并给出安全文案，
	// 不必在这里先探一次（少一条会漂的判据）。
	err := a.startTunnel()
	if !a.applyOpResult(seq, func() {
		if err != nil {
			a.fsm.lastErr = safeText(err.Error(), MaxMenuRunes*2)
			a.fsm.On(EvStartFailed)
			return
		}
		// 命令成功 ≠ 隧道健康：等探针在 startWait 内报出真实事实，
		// 到点没等到由 refreshOnce 判 EvStartTimeout。
		a.deadline = time.Now().Add(startWait)
	}) {
		return
	}
	a.render()
}

func (a *App) onUserStop() {
	a.mu.Lock()
	if !a.fsm.CanStop() {
		a.mu.Unlock()
		return
	}
	_, act, _ := a.fsm.On(EvStop)
	var seq uint64
	do := act == ActionDoStop
	if do {
		seq = a.nextOpLocked()
	}
	a.mu.Unlock()

	if do {
		// 记住「用户要隧道停着」；**不停 mynetd**
		if err := saveIntent(trayIntent{WantNode: false}); err != nil {
			a.notice("意图保存失败：重启托盘后可能自动恢复连接")
		}
		go a.runStop(seq)
	}
	a.render()
}

func (a *App) runStop(seq uint64) {
	defer func() {
		if r := recover(); r != nil {
			a.failOp(seq, EvStopFailed, "断开异常: %v", r)
		}
	}()
	err := a.stopTunnel()
	if !a.applyOpResult(seq, func() {
		if err != nil {
			// 命令都没发出去/被拒：不进「正在断开」等待，直接落异常并报原因。
			// 旧版无论成败都设 deadline，失败原因被 stopWait 后的超时文案覆盖。
			a.fsm.lastErr = safeText(err.Error(), MaxMenuRunes*2)
			a.fsm.On(EvStopFailed)
			return
		}
		a.deadline = time.Now().Add(stopWait)
	}) {
		return
	}
	a.render()
}

func (a *App) refreshOnce() {
	a.probeMu.Lock()
	defer a.probeMu.Unlock()
	// 探针在锁外：耗时的 HTTP 不能压在状态锁上，否则点击处理会被冻住。
	p, err := a.prob.Probe()
	if err != nil {
		// 探针自身故障不该让托盘卡死；按「服务不可用」处理
		p = Probe{Up: false}
	}

	a.mu.Lock()
	// 探不到就清空，别把上一轮的 one_line / overlay_ip 留在界面上冒充现状
	a.lastOneLine = p.OneLine
	a.lastPeersLine = peersMenuLine(p)
	a.lastTrafficLine = trafficMenuLine(p)
	a.overlayIP = validOverlayIP(p.OverlayIP)
	ev := eventFromProbe(p)

	// 过渡态超时：探针还没反映结果时，到点就判失败。
	// 只在 lastErr 为空时落超时文案，别盖掉已知的真实原因（§3）。
	if a.fsm.Busy() && !a.deadline.IsZero() && time.Now().After(a.deadline) {
		if a.fsm.State() == StateStarting {
			ev = EvStartTimeout
		} else {
			ev = EvStopTimeout
		}
		a.deadline = time.Time{}
	}

	a.fsm.On(ev)
	a.mu.Unlock()
	a.render()
}

// render 刷新界面。测试用 renderFn 换掉出口（见 App.renderFn 注释）。
func (a *App) render() {
	if a.renderFn != nil {
		a.renderFn()
		return
	}
	a.push(a.snapshot())
}

// snapshot 在 mu 内算出一份自洽的渲染数据（状态、文案、可点性同源）。
func (a *App) snapshot() view {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.renderSeq++
	title, tooltip := a.statusTextLocked()
	autoTitle := a.autoTitle
	if autoTitle == "" {
		autoTitle = autoTitleUnknown
	}
	st := a.fsm.State()
	toggleTitle, toggleEnabled := toggleFor(st, a.fsm.CanStart(), a.fsm.CanStop(), a.fsm.Busy())
	refreshEnabled := !a.fsm.Busy() && (st == StateRunning || st == StateDegraded)
	return view{
		seq:            a.renderSeq,
		title:          title,
		tooltip:        tooltip,
		peersLine:      a.lastPeersLine,
		trafficLine:    a.lastTrafficLine,
		toggleTitle:    toggleTitle,
		toggleEnabled:  toggleEnabled,
		refreshEnabled: refreshEnabled,
		overlayIP:      a.overlayIP,
		autoTitle:      autoTitle,
		uiMode:         normalizeTrayUIMode(a.uiMode),
		icon:           iconKindFor(st),
	}
}

// toggleFor 合并项的文案与可点性。纯函数，判据只出自 FSM。
//
// Failed 同时满足 CanStart 与 CanStop —— 取「连接」（重试）：连接异常时用户
// 要的是恢复；真想断开的场景多半是隧道进程还赖着，而进程一没，下一轮探针
// 就把状态落到 Stopped，这一项自己就变成「连接隧道」，不会少给用户能力。
//
// 过渡态用状态机自己的进行时文案（「正在连接…」）并禁用：菜单不许在进度期间
// 再发一次写操作，也不许用一个静止的动词冒充正在进行的事。
//
// SvcDown 落到 default：文案保持「连接隧道」但禁用 —— 状态行已经写明
// 「本机服务不可用」，不需要第二处表达同一个事实。
func toggleFor(st State, canStart, canStop, busy bool) (title string, enabled bool) {
	switch {
	case busy:
		return st.Label(), false
	case canStart:
		return "连接隧道", true
	case canStop:
		return "断开隧道", true
	default:
		return "连接隧道", false
	}
}

// acceptPush 最新胜出：慢的那份快照不得覆盖已经推上去的新状态。
//
// 可达场景是真实的 —— render() = push(snapshot())，snapshot 与 push 用的是
// 两把锁，所以 G1 拿到 seq=5 之后、还没推之前，G2 完全可以拿 seq=6 并推完；
// 没有这道守卫，界面就会停在 seq=5 那份旧状态上。
//
// 单独抽出来是为了**可测**：push 里的 systray 调用在 darwin 是无条件 cgo，
// 没有事件循环就崩，所以顺序判定必须能脱离 cgo 被并发驱动。
func (a *App) acceptPush(seq uint64) bool {
	a.renderMu.Lock()
	defer a.renderMu.Unlock()
	if seq < a.pushedSeq {
		return false
	}
	a.pushedSeq = seq
	return true
}

// acceptIcon 图标只在态变了才推。
//
// 重复推送同一图标没有意义：Windows 那条腿每次 SetIcon 都要 md5 +
// stat + 一次 Shell_NotifyIcon（临时文件按内容哈希命名、缺失才写，不会堆积，
// 但通知是实打实的系统调用）；darwin 那条腿是一次主线程派发。
func (a *App) acceptIcon(k iconKind) bool {
	a.renderMu.Lock()
	defer a.renderMu.Unlock()
	if k == a.pushedIcon {
		return false
	}
	a.pushedIcon = k
	return true
}

// acceptCopyIP 同 acceptIcon：「复制虚拟 IP」的显隐只在值变了才推。
func (a *App) acceptCopyIP(ip string) bool {
	a.renderMu.Lock()
	defer a.renderMu.Unlock()
	if ip == a.pushedCopyIP {
		return false
	}
	a.pushedCopyIP = ip
	return true
}

func (a *App) acceptPeersLine(line string) bool {
	a.renderMu.Lock()
	defer a.renderMu.Unlock()
	if line == a.pushedPeers {
		return false
	}
	a.pushedPeers = line
	return true
}

func (a *App) acceptTrafficLine(line string) bool {
	a.renderMu.Lock()
	defer a.renderMu.Unlock()
	if line == a.pushedTraffic {
		return false
	}
	a.pushedTraffic = line
	return true
}

func (a *App) acceptUIMode(mode string) bool {
	a.renderMu.Lock()
	defer a.renderMu.Unlock()
	if mode == a.pushedUIMode {
		return false
	}
	a.pushedUIMode = mode
	return true
}

func (a *App) applyUIModeMenu(layout uiMenuLayout) {
	if a.mPanel != nil {
		a.mPanel.SetTitle(layout.PanelTitle)
		a.mPanel.SetTooltip(layout.PanelTooltip)
	}
	if a.mUIMode != nil {
		a.mUIMode.SetTitle(layout.ModeSwitchTitle)
		a.mUIMode.SetTooltip(layout.ModeSwitchTooltip)
	}
	setMenuVisible(a.mRefreshRoutes, layout.ShowRefreshRoutes)
	setMenuVisible(a.mCloudNodes, layout.ShowCloudNodes)
	setMenuVisible(a.mDiag, layout.ShowDiag)
	setMenuVisible(a.mAccelDNS, layout.ShowAccelAdvanced)
	setMenuVisible(a.mAccelDom, layout.ShowAccelAdvanced)
	if !layout.ShowPeers && a.mPeers != nil {
		a.mPeers.Hide()
	}
	if !layout.ShowTraffic && a.mTraffic != nil {
		a.mTraffic.Hide()
	}
}

func setMenuVisible(item *systray.MenuItem, visible bool) {
	if item == nil {
		return
	}
	if visible {
		item.Show()
	} else {
		item.Hide()
	}
}

// push 把快照推给 systray。**mu 锁外**执行：darwin 腿是无条件 cgo，会派发到
// 主线程，压在状态锁里等于让所有状态读写等一次 UI 往返。
func (a *App) push(v view) {
	if !a.acceptPush(v.seq) {
		return
	}
	// 只改菜单项与 tooltip，**不** systray.SetTitle
	// （macOS 菜单栏上的标题文字很占地方）。
	a.mStatus.SetTitle(v.title)
	a.mStatus.SetTooltip(v.tooltip)
	a.mAuto.SetTitle(v.autoTitle)
	systray.SetTooltip(v.tooltip)

	layout := menuLayoutForUIMode(v.uiMode)
	if a.acceptUIMode(layout.Mode) {
		a.applyUIModeMenu(layout)
		// 模式切换时重置 peers/traffic 缓存，确保切回专家模式能立刻展示。
		a.renderMu.Lock()
		a.pushedPeers = ""
		a.pushedTraffic = ""
		a.renderMu.Unlock()
	}

	if a.mPeers != nil && a.acceptPeersLine(v.peersLine) {
		if !layout.ShowPeers || v.peersLine == "" {
			a.mPeers.Hide()
		} else {
			a.mPeers.SetTitle(v.peersLine)
			a.mPeers.Show()
		}
	}
	if a.mTraffic != nil && a.acceptTrafficLine(v.trafficLine) {
		if !layout.ShowTraffic || v.trafficLine == "" {
			a.mTraffic.Hide()
		} else {
			a.mTraffic.SetTitle(v.trafficLine)
			a.mTraffic.Show()
		}
	}

	if a.acceptIcon(v.icon) {
		systray.SetTemplateIcon(trayIconBytes(v.icon, true), trayIconBytes(v.icon, false))
	}

	a.mToggle.SetTitle(v.toggleTitle)
	if v.toggleEnabled {
		a.mToggle.Enable()
	} else {
		a.mToggle.Disable()
	}
	if a.mRefreshRoutes != nil {
		if v.refreshEnabled {
			a.mRefreshRoutes.Enable()
		} else {
			a.mRefreshRoutes.Disable()
		}
	}

	// overlay_ip 是配置面的值，几乎从不变；变了才动菜单（Hide/Show 在 darwin
	// 是一次主线程派发，Windows 是一次 Shell_NotifyIcon 级别的更新）。
	// v.overlayIP 已由 validOverlayIP 规范成 net.IP.String()，是纯 ASCII，
	// 不再过 safeText。
	if a.acceptCopyIP(v.overlayIP) {
		if v.overlayIP == "" {
			a.mCopyIP.Hide()
		} else {
			a.mCopyIP.SetTitle("复制虚拟 IP (" + v.overlayIP + ")")
			a.mCopyIP.SetTooltip("复制 " + v.overlayIP + " 到剪贴板")
			a.mCopyIP.Show()
		}
	}
}

// notice 一次性提示（自启切换结果、意图保存失败等），活 noticeTTL 后自动消失。
//
// 存进状态、由渲染路径带上，而不是直接 SetTooltip：tooltip 会被新快照重画，
// 直写会立刻被冲掉，用户点了却什么都看不到（P3:114「点击失败可见」）。
// 文案固定不带 OS 原始 error —— 里面常是绝对路径，既不脱敏又会被 clamp 截断。
func (a *App) notice(text string) {
	a.mu.Lock()
	a.noticeText = safeText(text, MaxMenuRunes*2)
	a.noticeUntil = time.Now().Add(noticeTTL)
	a.mu.Unlock()
	a.render()
}

// statusText 算出状态行标题与 tooltip。加锁包装，供测试直接调。
func (a *App) statusText() (title, tooltip string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.statusTextLocked()
}

// statusTextLocked 纯计算，不碰 systray。调用方必须持 mu。
func (a *App) statusTextLocked() (title, tooltip string) {
	st := a.fsm.State()

	// 菜单标题只放状态短语：它会被 clamp 到 MaxMenuRunes，把原因拼进去
	// 等于把长文案截成半句，还占满常显的菜单行。原因进 tooltip。
	title = safeText("状态："+st.Label(), MaxMenuRunes)

	// 出 UI 的文本一律过 safeText：one_line 与 daemon message 实测可带换行、
	// BEL/ESC 控制字符、未遮蔽的私钥指纹与绝对路径（取证 fixture
	// status_secret_injection.json / connect_stage_failed.json）。
	var detail []string
	// 提示排最前：它是刚刚那次点击的直接反馈，比常态信息更该被看见。
	if a.noticeText != "" && time.Now().Before(a.noticeUntil) {
		detail = append(detail, a.noticeText)
	}
	if one := safeText(a.lastOneLine, MaxMenuRunes*2); one != "" {
		detail = append(detail, one)
	}
	// 只在坏状态显示原因：健康态留着上一轮的报错会误导。
	if st == StateFailed || st == StateSvcDown {
		if e := safeText(a.fsm.LastError(), MaxMenuRunes*2); e != "" {
			detail = append(detail, e)
		}
	}
	tooltip = title
	if len(detail) > 0 {
		tooltip = title + " · " + strings.Join(detail, "；")
	}
	return title, tooltip
}

func (a *App) openPanel()      { a.openURL(PanelURLForMode(a.base, a.currentUIMode())) }
func (a *App) openCloudNodes() { a.openURL(CloudNodesURL(a.base)) }

// onUserRefreshRoutes 托盘快捷刷新路由，成败均经 notice 上屏。
func (a *App) onUserRefreshRoutes() {
	if err := a.postCommand("refresh-routes"); err != nil {
		a.notice("刷新路由失败：" + safeText(err.Error(), MaxMenuRunes))
		return
	}
	a.notice("路由已刷新")
	a.refreshOnce()
}

// openDiag 直接落在面板的「诊断与日志」页。
//
// #diag 不是我编的深链：WebUI 自带 hash 路由（index.html:1429-1435 的 PAGES、
// :1481-1486 的 parseHash、:3167 启动即调用），#diag 就是那一页。
// 页面键改了这条就会静默退回概览页 —— TestDiagURLMatchesWebUIPage 盯着这件事。
func (a *App) openDiag() { a.openURL(DiagURL(a.base)) }

func (a *App) openURL(url string) { go openExternalURL(url) }

// openExternalURL 交给系统默认浏览器/处理器打开。
// 抽成包级函数是为了让 main 的单实例分支也能唤起面板（那时还没有 App）。
func openExternalURL(url string) {
	browserOpenMu.Lock()
	defer browserOpenMu.Unlock()
	if key, ok := panelTabKey(url); ok && reusePanelTab(url, key) {
		return
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err == nil {
		go func() { _ = cmd.Wait() }()
	}
}

// validOverlayIP 校验并规范化虚拟 IP。非法/缺失返回 ""（消费方据此隐藏菜单项）。
//
// 为什么必须自己验：overlay_ip 出自配置面（route.conf 本机行 → bundle →
// 旧 mynet.conf，mynet/node_status.go:521-539），是历史遗留字符串也能透出来，
// 不是从活接口读的事实。复制一个非法值进剪贴板，比不显示更糟（§8.1「不复制旧 IP」）。
// 规范化用 net.IP.String()：进剪贴板的是压缩后的规范写法，不是配置里的原样文本。
func validOverlayIP(s string) string {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return ""
	}
	return ip.String()
}

// copyOverlayIP 用户点「复制虚拟 IP」。
//
// 三条纪律（playbook P4 / §5.2）：
//   - 只认结构化字段 overlay_ip，**不解析 OneLine** —— 那是一句给人看的中文，
//     从里面抠 IP 等于造第二套判据，必然漂；
//   - 只在用户点击时写剪贴板，**从不读**剪贴板；
//   - 成败都上屏：点了没反应和「静默失败」是同一件事（P3:114 同一条纪律）。
func (a *App) copyOverlayIP() {
	a.mu.Lock()
	ip := a.overlayIP
	a.mu.Unlock()

	if ip == "" {
		// 菜单项此刻是隐藏的，正常点不到；真收到了就如实说没有。
		a.notice("当前没有可复制的虚拟 IP")
		return
	}
	write := a.clipFn
	if write == nil {
		write = platformClipboard
	}
	if err := write(ip); err != nil {
		// 不拼底层 err（含可执行文件路径）；固定短句（D20）。
		a.notice("复制到剪贴板失败")
		return
	}
	a.notice("已复制虚拟 IP " + ip)
}

// platformClipboard 写系统剪贴板。托盘只出 darwin / windows 两条腿
// （Makefile:147-153），所以这里也只实现这两条，其余如实报错，
// 不去猜 xclip / wl-copy 哪个在（那是没被构建、也没被验证过的路径）。
func platformClipboard(text string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("pbcopy")
	case "windows":
		// clip.exe 原样把 stdin 送进剪贴板。text 是 net.IP.String()，
		// 只含 ASCII，不涉及编码转换。
		cmd = exec.Command("clip")
	default:
		return errors.New("该平台不支持复制")
	}
	cmd.Stdin = strings.NewReader(text)
	return cmd.Run()
}

func (a *App) toggleAutoStart() {
	on, err := a.autoStart.IsEnabled()
	if err != nil {
		// 读不到就别猜着切：按 err 当「关着」去 Enable，可能把已经开着的东西
		// 再开一遍（注册表/launchctl 重复项），而且失败对用户完全不可见（D10）。
		a.notice("读取登录时启动状态失败")
		return
	}
	if on {
		err = a.autoStart.Disable()
	} else {
		err = a.autoStart.Enable()
	}
	if err != nil {
		a.notice(autoFailText(on, err))
	}
	// 成败都重读：失败也可能已经改了状态（Disable 会先删掉用户级那份、
	// 再报系统级仍在位），而菜单显示的必须是系统的真实状态，
	// 不是「我们刚请求的意图」。
	a.syncAutoMenu()
}

// autoFailText 自启切换失败的上屏文案。
//
// 我们自己造的错误是安全文案，原样上屏（errSystemManaged 得告诉用户
// 为什么改不了）；平台命令的 error 含 launchctl/reg 的原始输出与绝对路径，
// 只给固定短句（D20）。
func autoFailText(wasOn bool, err error) string {
	if errors.Is(err, errSystemManaged) {
		return err.Error()
	}
	if wasOn {
		return "关闭登录时启动失败"
	}
	return "开启登录时启动失败"
}

// syncAutoMenu 解析真实自启状态并触发一次渲染。
//
// AutoStarter 会 shell out（launchctl / 注册表），所以读在 mu 外；
// 结果存进 autoTitle，由 snapshot/push 走统一渲染出口 —— 直接 SetTitle
// 会和 push 并发写 systray，且在 darwin 是无条件 cgo（测试进不去）。
func (a *App) syncAutoMenu() {
	on, err := a.autoStart.IsEnabled()
	title := autoTitleFor(on, err)
	a.mu.Lock()
	a.autoTitle = title
	a.mu.Unlock()
	a.render()
}

// autoTitleFor 把「读得到吗 + 开着吗」翻成菜单文案。纯函数，可单测。
//
// D10/D11：读不到状态就明说「状态未知」，**不用「未勾选」冒充「已关闭」**——
// 那是一个未经验证的结论（与冷启动不得先断言「已停止」同一条纪律）。
// 旧版 `on, _ := IsEnabled()` 把 err 丢掉，于是 launchctl 查询失败时
// 菜单显示「未勾选」，用户再点一次会去 Enable 一个可能已经开着的东西。
//
// 用「登录时启动」而不是「开机启动」：登记的是 LaunchAgent / Run 键，
// 触发点是用户登录，不是引导（P4 文案明确）。
func autoTitleFor(on bool, err error) string {
	switch {
	case err != nil:
		return autoTitleUnknown
	case on:
		return "登录时启动 ✓"
	default:
		return "登录时启动"
	}
}

// 配置导入/导出已从托盘移除（D13 改判，见 docs/TRAY_T0_BASELINE.md §6）。
//
// 阻塞点是**读 root 的目录**，不是「托盘不能写盘」。分开看：
//
//	导出：要读 conf/**/security/<nodeId>.private（0600，在 0700 的 conf/ 下），
//	      而 conf/ 在 root 的系统级 home（main.go:41-50 定 /opt/mynet，
//	      utils.PlatformDefaultHome 注释自陈「系统级唯一，不设用户级模式」，
//	      全仓零 chown）⇒ 以登录用户身份跑的托盘**读不出来**。
//	      写盘本身没问题：托盘写登录用户自己的下载目录很自然。
//	导入：要写回 root 的 conf/ ⇒ 登录用户**写不进去**；真正该落盘的是 daemon。
//	旧版还把失败静默 return，用户点了没反应也看不出为什么。
//
// 正解在 daemon 侧：包体只有几百字节（cmd_config.go:44-47 已排除可再生的
// driver/** 投影），导出=内存 tar 走响应流、导入=浏览器上传走专用端点，
// 既不碰 -o 任意路径（那会让未鉴权调用方指挥 root 截断覆写任意文件），
// 也不需要把密钥落盘再想办法取回。

// AutoStarter 开机自启。
type AutoStarter interface {
	IsEnabled() (bool, error)
	Enable() error
	Disable() error
}

// PanelURL 拼面板地址。**必须是 /gui/**：根路径返回 JSON 壳，/ui/ 只做跳转。
// 业务面板在 Quasar SPA（webui-spa-playbook：无 fallback 业务台）。
func PanelURL(base string) string {
	return "http://" + base + "/gui/"
}

// CloudNodesURL 面板「我的设备」页。
func CloudNodesURL(base string) string {
	return "http://" + base + "/gui/cloud/nodes"
}

// DiagURL 面板「诊断与日志」页。基于 SPA 路由，不写旧 hash。
func DiagURL(base string) string {
	return "http://" + base + "/gui/diagnostics"
}

// ProxyURL 面板「加速 / 域名清单」页（桌面三卡片；网关为 /gui/split）。
func ProxyURL(base string) string {
	return "http://" + base + "/gui/acceleration"
}

// toggleAccel 通过桌面加速 API 开启/关闭 DNS hook；托盘不再直接拼命令，
// 状态、配置和 WebUI 共用同一个窄接口。
// 未登录云端账号时，严格禁止开启 AI 加速（fail-closed）；已开启时允许关闭。
func (a *App) toggleAccel() {
	code, body, err := a.getJSON("/api/v1/acceleration/status")
	if err != nil || code != http.StatusOK {
		a.notice("加速状态不可用")
		return
	}
	var env struct {
		Success bool `json:"success"`
		Data    struct {
			CloudLoggedIn *bool `json:"cloud_logged_in"`
			Config        struct {
				Enabled       bool     `json:"enabled"`
				DNSSources    []string `json:"dns_sources"`
				CustomDNS     []string `json:"custom_dns"`
				CustomDomains []string `json:"custom_domains"`
			} `json:"config"`
			Runtime struct {
				Active bool `json:"active"`
			} `json:"runtime"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &env) != nil || !env.Success {
		a.notice("加速状态不可用")
		return
	}
	cfg := env.Data.Config
	loggedIn := env.Data.CloudLoggedIn != nil && *env.Data.CloudLoggedIn
	// 本地已开启但运行态未生效（挂死/暂停/被外部覆盖）：直接走本地重启，不依赖云端权限校验，避免自锁。
	if cfg.Enabled && !env.Data.Runtime.Active {
		if err := apiErr(a.postJSON("/api/v1/acceleration/restart", map[string]any{})); err != nil {
			a.notice("重启加速失败：" + safeText(err.Error(), MaxMenuRunes))
			return
		}
		a.accelDirectory.until = time.Time{}
		a.notice("加速已重启")
		a.syncAccelMenu()
		return
	}
	// 菜单动作与运行态对齐：
	//   运行中（active）→ 关闭（关偏好，离线可用）
	//   未开启 → 开启（需云端校验）
	wantStart := !cfg.Enabled || !env.Data.Runtime.Active
	if wantStart && !loggedIn {
		a.notice("请先登录云端账号后再开启 AI 加速")
		return
	}
	if wantStart {
		a.mu.Lock()
		blocked := strings.TrimSpace(a.accelCapabilityBlocked)
		a.mu.Unlock()
		if blocked != "" {
			a.notice(blocked)
			return
		}
	}
	cfg.Enabled = wantStart
	if wantStart {
		if err := apiErr(a.postJSON("/api/v1/acceleration/install", map[string]any{})); err != nil {
			a.notice("安装本机加速失败：" + safeText(err.Error(), MaxMenuRunes))
			return
		}
	}
	// dns_enabled 必须随 enabled 一起发：PUT 不带该字段时 Go 反序列化为 false，
	// apply 侧 `enabled && dns_enabled` 会把 hook 停掉，表现为「已启用但未生效」。
	// 配置保存是 PUT（/api/v1/acceleration 只收 GET|PUT；POST 405 会被当成功吞掉，
	// 表现为「托盘启动加速没用」）。
	if err := apiErr(a.putJSON("/api/v1/acceleration", map[string]any{"enabled": cfg.Enabled, "dns_enabled": cfg.Enabled, "dns_sources": cfg.DNSSources, "custom_dns": cfg.CustomDNS, "custom_domains": cfg.CustomDomains})); err != nil {
		a.notice("保存加速设置失败：" + safeText(err.Error(), MaxMenuRunes))
		return
	}
	if err := apiErr(a.postJSON("/api/v1/acceleration/apply", map[string]any{})); err != nil {
		a.notice("加速" + opText(cfg.Enabled) + "失败：" + safeText(err.Error(), MaxMenuRunes))
		return
	}
	a.notice("加速设置已更新")
	a.syncAccelMenu()
}

func opText(enable bool) string {
	if enable {
		return "开启"
	}
	return "关闭"
}

// openProxyPanel 打开面板 AI 加速页（域名白名单管理入口）。
func (a *App) openProxyPanel() {
	a.openURL(ProxyURL(a.base))
}

const maxTrayAccelDevices = 8

// trayAccelDevice 与 mynet_api GET /api/v1/acceleration/devices 契约对齐。
// 托盘不重写任何筛选规则，直接消费服务端权威列表。
type trayAccelDevice struct {
	NodeID            string `json:"node_id"`
	NodeName          string `json:"node_name"`
	OverlayIP         string `json:"overlay_ip"`
	AccessSource      string `json:"access_source"`
	AccessSourceLabel string `json:"access_source_label"`
	OwnerName         string `json:"owner_name"`
	Online            bool   `json:"online"`
	Bound             *bool  `json:"bound"`
	Selectable        bool   `json:"selectable"`
	UnavailableReason string `json:"unavailable_reason"`
}

func formatTrayAccelDeviceLabel(d trayAccelDevice, activeID string) string {
	name := strings.TrimSpace(d.NodeName)
	if name == "" {
		name = "设备 " + strings.TrimSpace(d.NodeID)
	}
	if d.AccessSource == "friend" {
		if owner := strings.TrimSpace(d.OwnerName); owner != "" {
			name = owner + " · " + name
		}
	}
	srcLabel := strings.TrimSpace(d.AccessSourceLabel)
	if srcLabel == "" {
		switch d.AccessSource {
		case "personal":
			srcLabel = "我的设备"
		case "friend":
			srcLabel = "好友共享"
		case "tenant":
			srcLabel = "网络区提供"
		}
	}
	label := name
	if srcLabel != "" {
		label += "（" + srcLabel + "）"
	}
	if !d.Selectable {
		reason := strings.TrimSpace(d.UnavailableReason)
		if reason == "" {
			reason = "不可用"
		}
		label += " · " + reason
	}
	if activeID != "" && strings.TrimSpace(d.NodeID) == activeID {
		label = "✓ " + label
	}
	return safeText(label, MaxMenuRunes*2)
}

func (a *App) fetchAuthoritativeAccelDevices() ([]trayAccelDevice, string, bool) {
	code, body, err := a.getJSON("/api/v1/acceleration/devices")
	if err != nil {
		return nil, "无法校验云端 AI 加速权限，请稍后重试", false
	}
	if code == http.StatusUnauthorized {
		return nil, "请先登录云端账号后再使用 AI 加速", false
	}
	if code != http.StatusOK {
		return nil, "获取云端加速设备失败，暂不可开启 AI 加速", false
	}
	var env struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
		Data    struct {
			Capability struct {
				EffectiveEnabled bool   `json:"effective_enabled"`
				BlockedReason    string `json:"blocked_reason"`
			} `json:"capability"`
			Devices []trayAccelDevice `json:"devices"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &env) != nil || !env.Success {
		msg := strings.TrimSpace(env.Message)
		if msg == "" {
			msg = "获取云端加速设备失败，暂不可开启 AI 加速"
		}
		return nil, msg, false
	}
	blocked := ""
	if !env.Data.Capability.EffectiveEnabled {
		blocked = strings.TrimSpace(env.Data.Capability.BlockedReason)
		if blocked == "" {
			blocked = "当前网络区未开启 AI 加速"
		}
	}
	for i := range env.Data.Devices {
		d := &env.Data.Devices[i]
		if d.Bound != nil && !*d.Bound {
			d.Selectable = false
			d.UnavailableReason = "设备尚未绑定"
		}
	}
	return env.Data.Devices, blocked, true
}

func (a *App) selectAccelDevice(idx int) {
	a.mu.Lock()
	loggedIn := a.cloudLoggedIn
	var d trayAccelDevice
	valid := idx >= 0 && idx < len(a.accelDevices)
	if valid {
		d = a.accelDevices[idx]
	}
	a.mu.Unlock()
	if !valid {
		return
	}
	if !loggedIn {
		a.notice("请先登录云端账号后再切换加速设备")
		return
	}
	a.switchAccelDevice(d)
}

func (a *App) switchAccelDevice(d trayAccelDevice) {
	if !d.Selectable {
		reason := strings.TrimSpace(d.UnavailableReason)
		if reason == "" {
			reason = "当前不可选"
		}
		a.notice("该加速设备不可用：" + safeText(reason, MaxMenuRunes))
		return
	}
	if err := apiErr(a.postJSON("/api/v1/acceleration/device", map[string]any{"node_id": d.NodeID})); err != nil {
		a.notice("切换加速设备失败：" + safeText(err.Error(), MaxMenuRunes))
		return
	}
	name := strings.TrimSpace(d.NodeName)
	if name == "" {
		name = d.NodeID
	}
	a.notice("已切换加速设备：" + safeText(name, MaxMenuRunes))
	a.syncAccelMenu()
}

// syncAccelMenu 拉 dns-hook status 与权威加速设备列表，更新子菜单文案与快速切换列表。
// shell out / HTTP 在锁外；结果只写文案并 render。
func (a *App) syncAccelMenu() {
	a.accelMu.Lock()
	defer a.accelMu.Unlock()
	code, body, err := a.getJSON("/api/v1/acceleration/status")
	nodeText := "加速设备：—"
	title, action, dns := "加速：状态未知", "加速状态不可用", "DNS：状态未知"
	loggedIn := false
	enabled := false
	active := false
	activeExitID := ""
	session := ""
	if err == nil && code == http.StatusOK {
		var env struct {
			Success bool `json:"success"`
			Data    struct {
				CloudLoggedIn    *bool  `json:"cloud_logged_in"`
				Session          string `json:"cloud_session_revision"`
				ActiveExitNodeID string `json:"active_exit_node_id"`
				Config           struct {
					Enabled bool `json:"enabled"`
				} `json:"config"`
				Runtime struct {
					State   string `json:"state"`
					Active  bool   `json:"active"`
					Domains int    `json:"domains"`
					// ExitProbe 运行顺位探测。
					ExitProbe exitProbeBrief `json:"exit_probe"`
				} `json:"runtime"`
			} `json:"data"`
		}
		if json.Unmarshal(body, &env) == nil && env.Success {
			loggedIn = env.Data.CloudLoggedIn != nil && *env.Data.CloudLoggedIn
			enabled = env.Data.Config.Enabled
			session = env.Data.Session
			activeExitID = strings.TrimSpace(env.Data.ActiveExitNodeID)
			r := env.Data.Runtime
			active = r.Active
			if !active || !env.Data.Config.Enabled || (r.ExitProbe.Monitoring && !r.ExitProbe.Reachable) {
				activeExitID = ""
			} else if activeExitID == "" && r.ExitProbe.Monitoring && r.ExitProbe.Reachable {
				activeExitID = strings.TrimSpace(r.ExitProbe.NodeID)
			}
			title, action, dns = accelMenuTextStructured(env.Data.Config.Enabled, r.State, r.Active, r.Domains)
			if active && env.Data.Config.Enabled && r.ExitProbe.Monitoring && !r.ExitProbe.Reachable {
				title = "加速：暂无可达出口"
			}
			nodeText = "加速设备：" + accelNodeMenuText(r.ExitProbe)
			interrupted := r.State == "dns_overridden"
			a.mu.Lock()
			notify := interrupted && !a.accelInterrupted
			a.accelInterrupted = interrupted
			a.mu.Unlock()
			if notify {
				a.notice("加速已中断：系统 DNS 已被外部更改，自动接管已暂停")
			}
		}
	}

	if a.mAccelNode != nil {
		a.mAccelNode.SetTitle(nodeText)
	}
	var devices []trayAccelDevice
	blockedReason := ""
	if loggedIn {
		c := &a.accelDirectory
		if c.session != session || !time.Now().Before(c.until) {
			c.session = session
			c.devices, c.blocked, c.ok = a.fetchAuthoritativeAccelDevices()
			ttl := 5 * time.Second
			if c.ok && session != "" {
				ttl = 30 * time.Second
			}
			c.until = time.Now().Add(ttl)
		}
		list, blocked, ok := c.devices, c.blocked, c.ok
		if ok {
			devices = list
			blockedReason = blocked
		} else {
			devices = nil
			blockedReason = strings.TrimSpace(blocked)
			if blockedReason == "" {
				blockedReason = "获取云端加速设备失败，暂不可开启 AI 加速"
			}
		}
	} else {
		a.accelDirectory.until = time.Time{}
		blockedReason = "请先登录云端账号后再开启 AI 加速"
	}

	a.mu.Lock()
	a.cloudLoggedIn = loggedIn
	a.accelActiveExitID = activeExitID
	a.accelCapabilityBlocked = blockedReason
	a.accelDevices = devices
	a.mu.Unlock()

	if a.mAccel != nil {
		a.mAccel.SetTitle(title)
	}
	if a.mAccelOn != nil {
		// 本机已开启（无论是运行中要关闭，还是已暂停/中断要本地重启）均不因云端不可校验而锁死。
		if !loggedIn && !active && !enabled {
			a.mAccelOn.SetTitle("请先登录云端账号")
			a.mAccelOn.Disable()
		} else if blockedReason != "" && !active && !enabled {
			a.mAccelOn.SetTitle(safeText(blockedReason, MaxMenuRunes))
			a.mAccelOn.Disable()
		} else {
			a.mAccelOn.SetTitle(action)
			a.mAccelOn.Enable()
		}
	}
	if a.mAccelDNS != nil {
		a.mAccelDNS.SetTitle(dns)
	}
	a.renderAccelDeviceSlots(loggedIn, blockedReason, activeExitID, devices)
}

func (a *App) renderAccelDeviceSlots(loggedIn bool, blockedReason, activeExitID string, devices []trayAccelDevice) {
	if a.mAccelSwitchEmpty != nil {
		switch {
		case !loggedIn:
			a.mAccelSwitchEmpty.SetTitle("请先登录云端账号")
			a.mAccelSwitchEmpty.Show()
		case blockedReason != "":
			a.mAccelSwitchEmpty.SetTitle(safeText(blockedReason, MaxMenuRunes))
			a.mAccelSwitchEmpty.Show()
		case len(devices) == 0:
			a.mAccelSwitchEmpty.SetTitle("暂无可用加速设备")
			a.mAccelSwitchEmpty.Show()
		default:
			a.mAccelSwitchEmpty.Hide()
		}
	}
	for i, slot := range a.mAccelDeviceSlots {
		if slot == nil {
			continue
		}
		if !loggedIn || blockedReason != "" || i >= len(devices) {
			slot.Hide()
			continue
		}
		d := devices[i]
		slot.SetTitle(formatTrayAccelDeviceLabel(d, activeExitID))
		if d.Selectable {
			slot.Enable()
		} else {
			slot.Disable()
		}
		slot.Show()
	}
}

func accelMenuTextStructured(wanted bool, state string, active bool, domains int) (title, action, dns string) {
	if state == "dns_overridden" {
		return "加速：已中断", "重新开启加速", "DNS：已被外部更改"
	}
	if active {
		return "加速：运行中", "关闭加速", fmt.Sprintf("DNS：加速 %d 个域名", domains)
	}
	if wanted {
		// 已暂停（等待隧道/节点/DNS）：动作是「启动」而不是「关闭」——
		// 偏好仍开着，点一下应重试拉起，不能把等待误当成运行中去停。
		switch state {
		case "waiting_node":
			return "加速：已暂停", "启动加速", "DNS：等待加速设备可达"
		case "waiting_dns":
			return "加速：已暂停", "启动加速", "DNS：等待解析可用"
		case "failed":
			return "加速：启动异常", "启动加速", "DNS：未运行，请重试或查看诊断"
		default:
			return "加速：已暂停", "启动加速", "DNS：等待隧道连接"
		}
	}
	return "加速：未开启", "开启加速", "DNS：已停止"
}

// exitProbeBrief 与 acceleration/status 的 runtime.exit_probe 对齐（驱动探活）。
type exitProbeBrief struct {
	Recovering bool    `json:"recovering"`
	PCOrder    int     `json:"pc_order"`
	Target     string  `json:"target"`
	NodeID     string  `json:"node_id"`
	Driver     string  `json:"driver"`
	Link       string  `json:"link"`
	Reachable  bool    `json:"reachable"`
	RTTMs      float64 `json:"rtt_ms"`
	Monitoring bool    `json:"monitoring"`
}

// formatExitProbeLine 加速设备探测摘要。未监测且无结果返回空串。
func formatExitProbeLine(p exitProbeBrief) string {
	if !p.Monitoring && !p.Reachable {
		return ""
	}
	if !p.Monitoring {
		return "节点未监测"
	}
	if p.Reachable && p.Recovering {
		return "恢复确认中"
	}
	if p.Reachable {
		if p.RTTMs > 0 {
			return fmt.Sprintf("节点可达 %.0fms", p.RTTMs)
		}
		return "节点可达"
	}
	return "节点不可达"
}

// accelNodeMenuText 「加速设备：」后半段文案。不展示 node_id（用户看不懂）。
func accelNodeMenuText(p exitProbeBrief) string {
	if !p.Monitoring && !p.Reachable {
		return "未监测"
	}
	if !p.Monitoring {
		return "未监测"
	}
	if p.Reachable && p.Recovering {
		return "恢复确认中"
	}
	if p.Reachable {
		prefix := ""
		if p.PCOrder >= 1 && p.PCOrder <= 3 {
			prefix = fmt.Sprintf("第 %d 顺位 · ", p.PCOrder)
		}
		if p.RTTMs > 0 && p.RTTMs < 1 {
			return prefix + "可达 <1ms"
		}
		if p.RTTMs > 0 {
			return prefix + fmt.Sprintf("可达 %.0fms", p.RTTMs)
		}
		return prefix + "可达"
	}
	return "不可达"
}

// accelMenuText 将运行事实与恢复偏好分别表达：等待恢复不等于 hook 仍在运行。
func accelMenuText(out string) (title, action, dns string) {
	if strings.Contains(out, "state=dns_overridden") {
		return "加速：已中断", "重新开启加速", "DNS：已被外部更改 · 自动接管已暂停"
	}
	if strings.Contains(out, "state=dns_unknown") {
		return "加速：状态待确认", "关闭加速", "DNS：无法确认系统接管状态"
	}
	if strings.Contains(out, "alive=true") {
		pins := "0"
		if i := strings.Index(out, "pins="); i >= 0 {
			rest := out[i+len("pins="):]
			j := 0
			for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
				j++
			}
			if j > 0 {
				pins = rest[:j]
			}
		}
		return "加速：运行中", "关闭加速", "DNS：钩子运行中 · 加速 " + pins
	}
	if strings.Contains(out, "state=waiting_node") {
		return "加速：已暂停", "启动加速", "DNS：已停止 · 等待加速设备可达"
	}
	if strings.Contains(out, "state=waiting_dns") {
		return "加速：已暂停", "启动加速", "DNS：已停止 · 等待解析可用"
	}
	if strings.Contains(out, "state=failed") {
		return "加速：启动异常", "启动加速", "DNS：未运行，请重试或查看诊断"
	}
	if strings.Contains(out, "wanted=true") {
		return "加速：已暂停", "启动加速", "DNS：已停止 · 等待隧道连接"
	}
	return "加速：未开启", "开启加速", "DNS：已停止 · 未接管"
}

// postJSON POST 并返回 body（status 解析用；不走 postCommand 的 success 判定）。
func (a *App) postJSON(path string, payload map[string]any) (int, []byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, err
	}
	return a.post(path, raw)
}

// putJSON PUT 并返回 body。/api/v1/acceleration 只收 GET|PUT，
// 托盘保存加速配置必须走这里（POST 会被 405 拒掉且旧代码当成功吞掉）。
func (a *App) putJSON(path string, payload map[string]any) (int, []byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, err
	}
	return a.doJSON(http.MethodPut, path, raw)
}

// apiErr 校验本机 API 写调用的两层结果：HTTP 状态码 + success 信封。
//
// postJSON/putJSON 只把网络故障当 err，405/409/502 这类应用失败必须在这里
// 挡住——否则「保存加速设置失败」永远不出现，按钮点了没反应还没有提示。
// 不拼 body 原文（D7）；只取信封里的 message，再过 apiFailure 清洗。
func apiErr(code int, body []byte, err error) error {
	if err != nil {
		return err
	}
	var env struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(body, &env)
	if code >= 200 && code < 300 && env.Success {
		return nil
	}
	if env.Message != "" {
		return apiFailure(env.Message, "")
	}
	return fmt.Errorf("本机服务返回 HTTP %d", code)
}

func (a *App) getJSON(path string) (int, []byte, error) {
	req, err := http.NewRequest(http.MethodGet, "http://"+a.base+path, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Origin", "http://"+a.base)
	resp, err := a.hc.Do(req)
	if err != nil {
		return 0, nil, errors.New(msgSvcDown)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxCmdBody))
	return resp.StatusCode, body, nil
}

// selfPath 自身可执行文件路径（写自启用）。
func selfPath() string {
	p, err := os.Executable()
	if err != nil {
		return ""
	}
	return p
}

func accelToggleOp(out string) string {
	if strings.Contains(out, "state=dns_overridden") {
		return "start"
	}
	// 已暂停（wanted 但未 alive）→ 启动重试，不是关闭偏好。
	if strings.Contains(out, "alive=true") {
		return "stop"
	}
	return "start"
}
