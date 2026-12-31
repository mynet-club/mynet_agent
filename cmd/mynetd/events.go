package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mynet-club/mynet_agent/mynetd/bundle"
	"github.com/mynet-club/mynet_agent/mynetd/commands"
	"github.com/mynet-club/mynet_agent/mynetd/lifecycle"
	"github.com/mynet-club/mynet_agent/shared/logger"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// commandPullTimeout 一次 command_queued 处理（拉取 + 执行 + 回报）的总超时。
const commandPullTimeout = 2 * time.Minute

// 网关事件 → 执行器动作的映射。
//
// 后端的 GatewayNotifier 发三类事件，且 data 仅带定位信息（command_id / generation）：
//
//	route_changed  → mynet refresh-routes --auto（拓扑/路由变化，就地可完成）
//	bundle_changed → mynet refresh-config --auto（配置包 generation 变更，就地可完成）
//	command_queued → **pull 模型**：回后端拉 GET /api/v1/node/commands，
//	                 逐条执行并回报（见 runCommandPull）
//
// 前两类映射到既有的 commands.Plan argv，避免重抄一份命令表。
var eventToOp = map[string]string{
	"bundle_changed": commands.OpNodeRefresh,
	"route_changed":  commands.OpRouteRefresh,
}

// eventDispatcher 串行执行事件触发的动作。
//
// 为什么要有 inFlight 守卫：事件处理跑在独立 goroutine 上（不能阻塞 WS 读循环，
// 否则 ping 与结果回传都卡住），但若后端连续广播，多个 `mynet apply` /
// `refresh-*` 会并发写 OS 路由与驱动配置——这正是本项目踩过的坑
// （跨驱动路由互相污染）。同一时刻只允许一个在跑，后来的直接丢弃并记日志：
// 事件语义是「有变化，去刷新」，不是「刷新 N 次」，合并是安全的。
type eventDispatcher struct {
	remoteMCP func(context.Context, string, string) error
	jobs      *lifecycle.Tasks
	initJobs  sync.Once
	exec      func(argv []string) (string, string, error)
	nodeID    string
	inFlight  atomic.Bool
	logf      func(format string, args ...any)

	// pull / report 构成 command_queued 的完整链路。
	// 二者可为 nil（未配 gateway 或无节点身份），此时 command_queued 明确记日志说明缺什么，
	// 而不是静默忽略——静默忽略的症状是「后端下了命令但节点毫无反应」。
	pull   func(ctx context.Context) ([]pendingCommand, error)
	report func(ctx context.Context, res commands.Result) error

	// syncBundle 由 setBundleSyncer 注入（未装配时为 nil）。
	// bundle_changed 必须**先拉后刷**：refresh-config 读的是 var/bundle.json，
	// 不先拉就只能读到上一版、或者根本没有那个文件（V1-10① 的断点）。
	syncBundle      func(ctx context.Context) (string, error)
	syncApprovedUTC func()

	// tryConfigExclusive 与 HTTP 写面（connect / config 写）共用同一把互斥：
	// 拿到锁则 fn 独占执行，拿不到返回 false（用户写进行中，事件侧让路）。
	// 未装配时为 nil，退化为直接跑（旧单进程行为）。
	//
	// 为什么必须接：connect 的 `config pull` 自己会触发 bundle_changed，
	// 事件侧再跑 service.reload（= gnb Stop+Start）会与 connect 的 service start
	// 抢同一把驱动生命周期锁 —— 两边都卡到 exec 60s 被 SIGKILL，
	// 若恰在 Stop 之后被杀，隧道就停在「已断开」（2026-10-17 实测）。
	tryConfigExclusive func(fn func() error) bool

	// pending 是「跑的时候又来事件」的补跑队列（按事件名合并，见 runExclusive）。
	pendingMu sync.Mutex
	pending   map[string]func()

	// failedResults 暂存因 WS 断线/瞬断导致回报失败的命令结果，待 OnConnect 后补发。
	failedResultsMu sync.Mutex
	failedResults   []commands.Result

	// onLifecycleDone 在 bundle 落地链（可能重载驱动/改隧道）结束后回调，
	// 用于通知 heartbeatLoop 失效一次启动快照以刷新 vpn_interfaces 运行态。
	onLifecycleDone func()
	friendLANWake   chan<- struct{}

	// isDriverRunning 经组合根注入的执行器判活（mynet service status），
	// 遵守 B2 边界且兼容 macOS launchd 与 OpenWrt procd / WireGuard。
	isDriverRunning func() bool

	// wantRunning 读取用户启停意图（tunnelstate.Load().WantRunning）。
	// 用户主动断开时 bundle_changed 只落配置投影，不强行拉起隧道。
	wantRunning func() bool

	// deferredReloadArmed 防止遇锁延迟补跑重复定时。
	deferredReloadArmed atomic.Bool
	// Startup runs outside the WS dispatcher. Serialize executor calls too.
	lifecycleMu      sync.Mutex
	projectionFailed bundle.Projection
}

const (
	maxPendingResults    = 32
	deferredReloadDelay  = 3 * time.Second
	commandLockRetries   = 5
	commandLockRetryWait = 2 * time.Second
)

// setConfigExclusive 注入与 HTTP 写面共享的互斥（main.go 装配 api.TryRunExclusive）。
func (d *eventDispatcher) setConfigExclusive(fn func(func() error) bool) {
	d.tryConfigExclusive = fn
}

// setDriverRunning 注入执行器侧的驱动存活探测（遵守 B2）。
func (d *eventDispatcher) setDriverRunning(fn func() bool) {
	d.isDriverRunning = fn
}

// setWantRunning 注入用户启停意图读取。
func (d *eventDispatcher) setWantRunning(fn func() bool) {
	d.wantRunning = fn
}

// bundleStatusUpdated 是 bundleStore.Sync 在拿到新版时返回的标记
// （另一种是 "unchanged"，即后端返 304）。
const bundleStatusUpdated = "updated"

// bundleSyncTimeout 一次 bundle 拉取的超时。
//
// 比 backRequestTimeout 短：它跑在事件处理路径上，卡住会让后续事件全排队
// （inFlight 守卫是串行的）。超时就放弃这一次 —— 事件侧的补偿不是靠心跳轮询
// 兜底，而是靠「下次 WS 连接建立时补拉」（transport.OnConnect），
// 断线窗口越长、重连越多次，追平的机会越多。
const bundleSyncTimeout = 15 * time.Second

// setBundleSyncer 注入 bundle 拉取能力。与 heartbeat 的 setReporter 同一套做法：
// 依赖后绑，好让「没配 gateway / 无节点身份」时是明确的 nil 而不是假实现。
func (d *eventDispatcher) setBundleSyncer(fn func(ctx context.Context) (string, error)) {
	d.syncBundle = fn
}

// Production dispatchers receive a node group before publication. Tests that
// construct a standalone dispatcher get an independent lifetime.
func (d *eventDispatcher) tasks() *lifecycle.Tasks {
	d.initJobs.Do(func() {
		if d.jobs == nil {
			d.jobs = lifecycle.New(context.Background())
		}
	})
	return d.jobs
}

// pullBundle 拉一次 bundle。返回 (结果标记, 是否该继续跑刷新) ——
// false 表示**不该继续**：因为没有新配置可读，跑下去只会把「读 bundle 失败」
// 当成刷新失败报出来，那会把「上游没拉到」和「本地刷新坏了」两种故障混成一条日志。
func (d *eventDispatcher) pullBundle(name string) (string, bool) {
	return d.pullBundleContext(d.tasks().Context(), name)
}

func (d *eventDispatcher) pullBundleContext(parent context.Context, name string) (string, bool) {
	if parent.Err() != nil {
		return "", false
	}
	if d.syncBundle == nil {
		d.logf("event: %s —— bundle 拉取链未装配（未配 MYNET_GATEWAYS 或节点面密钥未就绪），"+
			"只能沿用本地已有的 var/bundle.json", name)
		return "", false
	}
	ctx, cancel := context.WithTimeout(parent, bundleSyncTimeout)
	defer cancel()

	status, err := d.syncBundle(ctx)
	if err != nil {
		d.logf("event: %s —— bundle 拉取失败，跳过本次刷新: %s", name, err)
		return "", false
	}
	d.logf("event: %s —— bundle %s", name, status)
	return status, true
}

// catchUpBundle 连接建立时补一次拉取（由 transport.OnConnect 触发）。
//
// 这是 WS 下发的自愈路径：网关推送是 fire-and-forget，节点断开（网络抖动、网关
// 重启、背压判死）期间后端广播的 bundle_changed **不会补发**。以前说「心跳会
// 兜住」，但心跳只做采集上报、根本不拉 bundle —— 于是「错过一次推送」实际等于
// 「配置永久滞后，直到进程重启」。现在每次连上都对一次 ETag：
//   - 304（unchanged）→ 仅补偿未完成的投影，不重载驱动（避免无谓的隧道抖动）
//   - updated         → 走完整落地链 runBundleLifecycle
//   - 拉取失败        → 只记日志，下次重连再试
func (d *eventDispatcher) catchUpBundle() {
	d.catchUpContext(d.tasks().Context())
}

func (d *eventDispatcher) catchUpContext(ctx context.Context) {
	status, ok := d.pullBundleContext(ctx, "ws 连接建立")
	if ctx.Err() != nil {
		// The cache may have committed before the socket closed. The next
		// connection can get a 304 and must still project the downloaded file.
		if ok && status == bundleStatusUpdated {
			d.projectionFailed.Store(true)
		}
		return
	}
	if ok && d.syncApprovedUTC != nil {
		d.syncApprovedUTC()
	}
	if !ok || !d.projectionFailed.NeedsApply(status == bundleStatusUpdated) {
		return
	}
	d.logf("event: 重连收到新配置或上次投影失败，执行落地链")
	d.runExclusive("reconnect", d.runBundleLifecycle)
}

// maxCommandsPerEvent 单次 command_queued 最多处理多少条命令。
//
// 后端每次只返 1 条并标记为执行中，正常情况拉几轮就空了。设上限是防止
// 后端侧状态机异常（命令永远回到 pending）时把节点拖进死循环。
const maxCommandsPerEvent = 32

func (d *eventDispatcher) Handle(name string, data map[string]string) {
	if name == "command_queued" {
		d.runCommandPull(data["command_id"])
		return
	}

	op, ok := eventToOp[name]
	if !ok {
		d.logf("event: 未知事件 %q，忽略", name)
		return
	}
	d.runExclusive(name, func() {
		if name == "bundle_changed" {
			if _, ok := d.pullBundle(name); !ok {
				return
			}
			d.runBundleLifecycle()
			if d.syncApprovedUTC != nil {
				d.syncApprovedUTC()
			}
			return
		}
		res := commands.Run(d.exec, commands.Request{Op: op}, d.nodeID)
		if res.OK {
			d.logf("event: %s → %s 执行成功", name, op)
			return
		}
		d.logf("event: %s → %s 执行失败: %s%s", name, op, res.Error, stderrSuffix(res.Stderr))
	})
}

// runBundleLifecycle bundle 变更后的完整落地链。
func (d *eventDispatcher) runBundleLifecycle() {
	d.lifecycleMu.Lock()
	defer d.lifecycleMu.Unlock()
	if d.tasks().Context().Err() != nil {
		return
	}
	run := func() error {
		return d.projectionFailed.Apply(d.tasks().Context(), func() error {
			if !d.applyBundle() {
				return errors.New("bundle projection failed")
			}
			return nil
		})
	}
	if d.tryConfigExclusive == nil {
		_ = run()
		return
	}
	if !d.tryConfigExclusive(run) {
		d.projectionFailed.Store(true)
		d.logf("event: 配置写入中，%s 后补跑配置投影", deferredReloadDelay)
		d.scheduleDeferredReload()
	}
}

// A cached download does not imply that every projection step succeeded.
func (d *eventDispatcher) applyBundle() bool {
	if !d.runLifecycleStep("刷新驱动配置", commands.OpNodeRefresh) {
		return false
	}
	if d.wantRunning != nil && !d.wantRunning() {
		d.logf("event: want_running=false，跳过 reload")
		return true
	}
	fp := driverConfFingerprint()
	if fp != "" && fp == lastReloadFingerprint() && d.driverLikelyRunning() {
		d.logf("event: 驱动配置未变，跳过 reload")
	} else {
		if !d.runLifecycleStep("重载驱动", commands.OpServiceReload) {
			return false
		}
		recordReloadFingerprint(fp)
		if d.onLifecycleDone != nil {
			d.onLifecycleDone()
		}
	}
	if !d.runLifecycleStep("装内核路由", commands.OpRouteUpdate) {
		return false
	}
	select {
	case d.friendLANWake <- struct{}{}:
	default:
	}
	return true
}

func (d *eventDispatcher) scheduleDeferredReload() {
	if !d.deferredReloadArmed.CompareAndSwap(false, true) {
		return
	}
	if !d.tasks().Go(func(ctx context.Context) {

		timer := time.NewTimer(deferredReloadDelay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			d.deferredReloadArmed.Store(false)
			return
		case <-timer.C:
			d.deferredReloadArmed.Store(false)
			d.runExclusive("deferred_reload", func() {
				if d.projectionFailed.Load() {
					d.runBundleLifecycle()
				}
			})
		}
	}) {
		d.deferredReloadArmed.Store(false)
	}
}

// runLifecycleStep 单步执行（跳过 reload 时刷路由用）。
func (d *eventDispatcher) runLifecycleStep(label, op string) bool {
	if d.tasks().Context().Err() != nil {
		return false
	}
	res := commands.Run(d.exec, commands.Request{Op: op}, d.nodeID)
	if res.OK {
		d.logf("event: bundle_changed → %s（%s）成功", label, op)
		return true
	}
	d.logf("event: bundle_changed → %s（%s）失败: %s%s", label, op, res.Error, stderrSuffix(res.Stderr))
	return false
}

// driverConfFingerprint 驱动投影指纹（node.conf/route.conf/address.conf/proxy.conf +
// ed25519/*.public + security/*.{private,public}）。
// 空串 = 算不出来（保守：调用方不得据此跳过 reload）。
func driverConfFingerprint() string {
	dir, err := utils.ActiveNodeRuntimeDir()
	if err != nil {
		return ""
	}
	return driverConfFingerprintOf(dir)
}

func driverConfFingerprintOf(dir string) string {
	names := []string{"node.conf", "route.conf", "address.conf", "ordinary.conf", "proxy.conf"}
	h := sha256.New()
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			h.Write([]byte(n + "!\n"))
			continue
		}
		h.Write([]byte(n + "\n"))
		h.Write(b)
	}
	// ed25519/*.public：gnb 启动时把对端公钥载入内存，纯换钥时四个投影文件不变，
	// 必须纳入指纹。目录缺失/为空/读失败时返回空串（保守：调用方不得跳过 reload）。
	if !hashFilteredDir(h, filepath.Join(dir, "ed25519"), "ed25519", true, ".public") {
		return ""
	}
	// security/*.{private,public}：自身密钥在投影重写场景下变化同样必须触发 reload。
	if !hashFilteredDir(h, filepath.Join(dir, "security"), "security", false, ".private", ".public") {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// hashFilteredDir 按字典序稳定哈希目录内匹配后缀的常规文件（含文件名与内容）。
// required=true 时，目录缺失/不可读或无匹配文件均返回 false（调用方保守返回空串）。
// required=false 时，目录不存在写缺失标记后返回 true；目录不可读或文件读取失败返回 false。
func hashFilteredDir(h io.Writer, dirPath, label string, required bool, suffixes ...string) bool {
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		if !required && os.IsNotExist(err) {
			_, _ = fmt.Fprintf(h, "%s!\n", label)
			return true
		}
		return false
	}
	var matched []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		for _, suf := range suffixes {
			if strings.HasSuffix(name, suf) {
				matched = append(matched, name)
				break
			}
		}
	}
	if required && len(matched) == 0 {
		return false
	}
	sort.Strings(matched)
	_, _ = fmt.Fprintf(h, "%s:%d\n", label, len(matched))
	for _, name := range matched {
		b, err := os.ReadFile(filepath.Join(dirPath, name))
		if err != nil {
			return false
		}
		_, _ = fmt.Fprintf(h, "%s/%s:%d\n", label, name, len(b))
		_, _ = h.Write(b)
		_, _ = h.Write([]byte("\n"))
	}
	return true
}

func lastReloadFingerprintFile() string {
	return filepath.Join(utils.VarDir(), "last-reload-fingerprint")
}

func lastReloadFingerprint() string {
	b, err := os.ReadFile(lastReloadFingerprintFile())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func recordReloadFingerprint(fp string) {
	if fp == "" {
		return
	}
	_ = os.WriteFile(lastReloadFingerprintFile(), []byte(fp+"\n"), 0o644)
}

// driverLikelyRunning 判活委派给执行器注入回调（mynet service status），
// 严格遵守 B2 边界并同时兼容 macOS launchd、OpenWrt procd 与 WireGuard。
func (d *eventDispatcher) driverLikelyRunning() bool {
	if d.isDriverRunning != nil {
		return d.isDriverRunning()
	}
	return false
}

// runCommandPull 收到 command_queued 后回后端拉命令、执行、回报结果。
//
// 这是 pull 模型：后端的 GatewayNotifier 只发「有新命令待执行」的通知，
// 命令内容要节点自己取（`GET /api/v1/node/commands`，后端侧 docblock 明写
// 「供控制面长连接在收到 command_queued 事件后调用」）。
func (d *eventDispatcher) runCommandPull(commandID string) {
	if d.pull == nil || d.report == nil {
		d.logf("event: command_queued（command_id=%s）—— 命令拉取链未装配"+
			"（缺 gateway 地址或节点身份），节点无法执行服务端下发的命令", commandID)
		return
	}

	d.runExclusive("command_queued", func() {
		ctx, cancel := context.WithTimeout(d.tasks().Context(), commandPullTimeout)
		defer cancel()

		for i := 0; i < maxCommandsPerEvent; i++ {
			if ctx.Err() != nil {
				return
			}
			batch, err := d.pull(ctx)
			if err != nil {
				d.logf("event: 拉取待执行命令失败: %v", err)
				return
			}
			if len(batch) == 0 {
				if i == 0 {
					d.logf("event: command_queued（command_id=%s）但后端无待执行命令"+
						"（可能已被别的连接取走或已过期）", commandID)
				}
				return
			}

			for _, cmd := range batch {
				if ctx.Err() != nil {
					return
				}
				d.executeOne(ctx, cmd)
			}
		}
		d.logf("event: 单次 command_queued 处理已达上限 %d 条，剩余仍在后端队列里，"+
			"下次 command_queued 事件或重连补拉会接着取", maxCommandsPerEvent)
	})
}

// remoteCommandsAllowed 读取 conf/mynetd.json 的 accept_remote_commands 开关。
// 缺文件或缺字段时默认 true（保持存量节点默认接受云端运维指令）。
func remoteCommandsAllowed() bool {
	p := filepath.Join(utils.ConfDir(), "mynetd.json")
	b, err := os.ReadFile(p)
	if err != nil {
		return true
	}
	var cfg struct {
		AcceptRemoteCommands *bool `json:"accept_remote_commands"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil || cfg.AcceptRemoteCommands == nil {
		return true
	}
	return *cfg.AcceptRemoteCommands
}

// setRemoteCommandsAllowed 原子写入 conf/mynetd.json 的 accept_remote_commands 开关（保留其余字段）。
func setRemoteCommandsAllowed(enabled bool) error {
	confDir := utils.ConfDir()
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		return err
	}
	p := filepath.Join(confDir, "mynetd.json")
	data := map[string]any{}
	if b, err := os.ReadFile(p); err == nil && len(b) > 0 {
		_ = json.Unmarshal(b, &data)
	}
	data["accept_remote_commands"] = enabled
	raw, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// executeOne 执行一条命令并回报结果。
//
// 映射不了 op 时**照样回报失败**，不能静默丢弃：后端侧那条命令已被标记为
// 「执行中」，不回报就会永远卡在那个状态（CPI-4 的教训：静默失效最难查）。
func (d *eventDispatcher) executeOne(ctx context.Context, cmd pendingCommand) {
	id := cmd.ID.String()
	if n, err := strconv.ParseUint(id, 10, 64); err != nil || n == 0 {
		d.logf("command: 缺少有效指令 ID，跳过且无法回报")
		return
	}
	if cmd.decodeError != "" {
		d.logf("command: id=%s %s", id, cmd.decodeError)
		d.reportResult(ctx, commands.Result{ID: id, Error: cmd.decodeError})
		return
	}

	if !remoteCommandsAllowed() {
		d.logf("command: 本机已关闭「接受云端远程监控与指令」（accept_remote_commands=false），拒绝执行 %s (id=%s)",
			cmd.Command, id)
		d.reportResult(ctx, commands.Result{
			ID:    id,
			OK:    false,
			Error: "remote monitoring/commands disabled by local policy",
		})
		return
	}

	if d.remoteMCP != nil && (cmd.Command == "mynet.mcp.enable" || cmd.Command == "mynet.mcp.disable" || cmd.Command == "mynet.mcp.receipt") {
		session, _ := cmd.Params["session"].(string)
		err := d.remoteMCP(ctx, cmd.Command, session)
		res := commands.Result{ID: id, OK: err == nil}
		if err != nil {
			res.Error = "远程调试请求未完成，请检查授权、设备版本和组网状态"
		}
		d.reportResult(ctx, res)
		return
	}
	op, ok := commands.OpFromBackCommand(cmd.Command)
	if !ok {
		d.logf("command: 后端下发了 agent 不认识的命令 %q（id=%s）—— 按失败回报，不静默忽略",
			cmd.Command, id)
		d.reportResult(ctx, commands.Result{
			ID:    id,
			OK:    false,
			Error: "unknown command: " + cmd.Command,
		})
		return
	}

	req := commands.Request{ID: id, Op: op, Args: stringifyParams(cmd.Params)}
	d.logf("command: 执行 %s → op=%s (id=%s)", cmd.Command, op, id)

	var res commands.Result
	if isExclusiveCommandOp(op) && d.tryConfigExclusive != nil {
		var acquired bool
		for attempt := 0; attempt < commandLockRetries; attempt++ {
			acquired = d.tryConfigExclusive(func() error {
				res = commands.Run(d.exec, req, d.nodeID)
				return nil
			})
			if acquired {
				break
			}
			select {
			case <-ctx.Done():
				res = commands.Result{ID: id, OK: false, Error: "等待配置写锁超时: " + ctx.Err().Error()}
				d.reportResult(ctx, res)
				return
			case <-time.After(commandLockRetryWait):
			}
		}
		if !acquired {
			res = commands.Result{ID: id, OK: false, Error: "本机配置写操作进行中，命令等待互斥锁超时"}
			d.logf("command: %s 等待配置互斥锁超时 (id=%s)", cmd.Command, id)
			d.reportResult(ctx, res)
			return
		}
	} else {
		res = commands.Run(d.exec, req, d.nodeID)
	}

	if !res.OK {
		d.logf("command: %s 执行失败: %s%s", cmd.Command, res.Error, stderrSuffix(res.Stderr))
	} else if isLifecycleCommandOp(op) && d.onLifecycleDone != nil {
		d.onLifecycleDone()
	}
	d.reportResult(ctx, res)
}

func isExclusiveCommandOp(op string) bool {
	switch op {
	case commands.OpServiceStart, commands.OpServiceStop, commands.OpServiceReload,
		commands.OpRouteUpdate, commands.OpNodeRefresh, commands.OpNodeUpdate,
		commands.OpRouteRefresh, commands.OpRefreshRoutesGnb, commands.OpRefreshRoutesWG,
		commands.OpRefreshAddressGnb, commands.OpRefreshAddressWG,
		commands.OpPluginProxyStart, commands.OpPluginProxyStop, commands.OpPluginProxyRestart:
		return true
	default:
		return false
	}
}

func isLifecycleCommandOp(op string) bool {
	switch op {
	case commands.OpServiceStart, commands.OpServiceStop, commands.OpServiceReload, commands.OpRouteUpdate:
		return true
	default:
		return false
	}
}

func (d *eventDispatcher) reportResult(ctx context.Context, res commands.Result) {
	if err := d.report(ctx, res); err != nil {
		// 回报失败必须吵出来并入队：待 WS 重连后补发，避免后端等 10 分钟超时重跑。
		d.enqueueFailedResult(res)
		d.logf("command: 结果回报失败（id=%s），已入队待重连补发: %v", res.ID, err)
	}
}

func (d *eventDispatcher) enqueueFailedResult(res commands.Result) {
	d.failedResultsMu.Lock()
	defer d.failedResultsMu.Unlock()
	for i := range d.failedResults {
		if d.failedResults[i].ID == res.ID {
			d.failedResults[i] = res
			return
		}
	}
	if len(d.failedResults) >= maxPendingResults {
		d.failedResults = d.failedResults[1:]
	}
	d.failedResults = append(d.failedResults, res)
}

// flushPendingResults 在 WS 重连建立后补发此前回报失败的命令结果。
func (d *eventDispatcher) flushPendingResults() {
	if d.report == nil {
		return
	}
	d.failedResultsMu.Lock()
	if len(d.failedResults) == 0 {
		d.failedResultsMu.Unlock()
		return
	}
	batch := d.failedResults
	d.failedResults = nil
	d.failedResultsMu.Unlock()

	ctx, cancel := context.WithTimeout(d.tasks().Context(), 30*time.Second)
	defer cancel()

	var remaining []commands.Result
	for i, res := range batch {
		if err := d.report(ctx, res); err != nil {
			d.logf("command: 重连补发结果失败（id=%s），保留待下次重连: %v", res.ID, err)
			remaining = append(remaining, batch[i:]...)
			break
		}
		d.logf("command: 重连补发结果成功（id=%s）", res.ID)
	}
	if len(remaining) > 0 {
		d.failedResultsMu.Lock()
		d.failedResults = append(remaining, d.failedResults...)
		if len(d.failedResults) > maxPendingResults {
			d.failedResults = d.failedResults[len(d.failedResults)-maxPendingResults:]
		}
		d.failedResultsMu.Unlock()
	}
}

// runExclusive 在单飞守卫下跑一个动作，**忙碌时不丢事件**。
//
// 为什么不是「直接丢弃」：丢弃的前提是同一次在跑的动作能看到新状态。这个前提
// 在两类场景下都不成立 ——
//  1. 在跑的是 command_queued（拉命令 + 执行，可能几分钟），此时 bundle_changed
//     到达被丢 → 新配置永远不落地，除非网关再推一次（它不会）；
//  2. 在跑的 bundle 拉取已经**越过**了拉取步骤，之后的推送若被丢，本地文件不会更新。
//
// 所以改成「按事件名合并补跑」：同名只记一份，当前动作结束后再跑一次。
// 合并仍然安全（语义是「去处理」而非「处理 N 次」），但不再丢失「有变化」这个事实。
func (d *eventDispatcher) runExclusive(name string, fn func()) {
	jobs := d.tasks()
	d.pendingMu.Lock()
	defer d.pendingMu.Unlock()
	if jobs.Context().Err() != nil {
		return
	}
	if d.inFlight.Load() {
		if d.pending == nil {
			d.pending = make(map[string]func())
		}
		d.pending[name] = fn
		d.logf("event: %s 合并补跑", name)
		return
	}
	d.inFlight.Store(true)
	if !jobs.Go(func(ctx context.Context) {
		if ctx.Err() == nil {
			fn()
		}
		for {
			tasks := d.takePending()
			if len(tasks) == 0 {
				return
			}
			for _, t := range tasks {
				if ctx.Err() == nil {
					t.fn()
				}
			}
		}
	}) {
		d.inFlight.Store(false)
	}
}

type pendingTask struct {
	name string
	fn   func()
}

// takePending 取空补跑队列（按名字排序，保证日志与测试的确定性）。
func (d *eventDispatcher) takePending() []pendingTask {
	d.pendingMu.Lock()
	defer d.pendingMu.Unlock()
	if d.tasks().Context().Err() != nil {
		d.pending = nil
	}
	if len(d.pending) == 0 {
		// Release under the same lock as admission, closing the late enqueue gap.
		d.inFlight.Store(false)
		return nil
	}
	out := make([]pendingTask, 0, len(d.pending))
	for name, fn := range d.pending {
		out = append(out, pendingTask{name: name, fn: fn})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	d.pending = nil
	return out
}

// stringifyParams 把后端的 params（任意 JSON 值）压成 commands.Request 要的
// map[string]string。非字符串值用 JSON 表示，避免丢信息。
func stringifyParams(params map[string]any) map[string]string {
	if len(params) == 0 {
		return nil
	}
	out := make(map[string]string, len(params))
	for k, v := range params {
		switch t := v.(type) {
		case string:
			out[k] = t
		case nil:
			out[k] = ""
		default:
			if raw, err := json.Marshal(t); err == nil {
				out[k] = string(raw)
			} else {
				out[k] = fmt.Sprintf("%v", t)
			}
		}
	}
	return out
}

func stderrSuffix(s string) string {
	if s == "" {
		return ""
	}
	if len(s) > 200 {
		s = s[len(s)-200:]
	}
	return " | stderr: " + s
}

// newEventDispatcher 组装事件分派器。
//
// exec 复用 mynetd 的执行器（桌面 exec mynet）。pull/report 为 nil 时
// command_queued 会明确记日志说明缺什么（见 runCommandPull）。
//
// 事件处理不持有长生命周期 ctx：动作由 runCommandPull 内部按 commandPullTimeout
// 限时，执行器自身也带超时（execMynet 内 60s）。
func newEventDispatcher(
	nodeID string,
	exec func(argv []string) (string, string, error),
	pull func(ctx context.Context) ([]pendingCommand, error),
	report func(ctx context.Context, res commands.Result) error,
) *eventDispatcher {
	return &eventDispatcher{
		exec:   exec,
		nodeID: nodeID,
		logf:   func(f string, a ...any) { logger.Info(fmt.Sprintf(f, a...)) },
		pull:   pull,
		report: report,
	}
}
