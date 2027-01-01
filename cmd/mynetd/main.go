// mynetd — 纯通信层常驻进程。
//
// root 要求**分模式**（用户 2026-09-25 裁定：节点模式要管 tun，root 是必须的）：
//   - console 模式（-console）：D-8/D-12，无 WS、无节点身份、不碰驱动 → **不需要 root**
//   - 节点模式（配了 MYNET_GATEWAYS）：要起 gnb（建 tun）、写内核路由、读 gnb.map
//     → **需要 root**。生产走 deploy/systemd/mynetd.service。
//     非 root 时不 fail-fast（理由见下面那段警告的注释），但会高声警告。
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/mynet-club/mynet_agent/mynetd/lifecycle"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/utc/provision"
	"github.com/mynet-club/mynet_agent/mynetd"
	"github.com/mynet-club/mynet_agent/mynetd/commands"
	"github.com/mynet-club/mynet_agent/mynetd/localapi"
	"github.com/mynet-club/mynet_agent/mynetd/nodes"
	"github.com/mynet-club/mynet_agent/mynetd/transport"
	"github.com/mynet-club/mynet_agent/shared"
	"github.com/mynet-club/mynet_agent/shared/config" // GUARD-OK 组合根：ProxyLoad/Save 注入源
	creds "github.com/mynet-club/mynet_agent/shared/creds"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/logger"
	"github.com/mynet-club/mynet_agent/shared/proxysync"
	"github.com/mynet-club/mynet_agent/shared/tipskb"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

var (
	flagListen  = flag.String("listen", mynetd.DefaultLocalAPI, "本机 API 监听")
	flagConsole = flag.Bool("console", false, "console 模式：无 WS、无节点身份（D-12）")
	flagOnce    = flag.Bool("once", false, "只探测一次心跳就退出（调试）")
	flagVersion = flag.Bool("version", false, "打印版本并退出")
)

func main() {
	flag.Parse()

	// 日志装配必须在任何日志输出之前 —— 否则前几条会走默认 handler，
	// 于是同一次运行里混着两种格式，日志系统解析会断在那几行上。
	// 默认 info + text + stderr；MYNET_LOG_FORMAT=json 切成结构化（V4-4）。
	if err := logger.InitFromEnv(); err != nil {
		fmt.Fprintf(os.Stderr, "logger: %v\n", err)
		os.Exit(2)
	}
	defer logger.Close()

	// 守护进程最需要「装的是哪个版本」——升级排查、心跳上报版本、远程排障都靠它。
	if *flagVersion {
		commit := utils.GitCommit
		if commit == "" || commit == "unknown" {
			if c := readVCSCommit(); c != "" {
				commit = c
			}
		}
		fmt.Printf("mynetd %s (%s)\n", utils.AppVersion, commit)
		fmt.Println("build:", utils.ReleaseBuild)
		return
	}

	// Windows 服务（SCM）：必须在检查 MYNET_HOME 与起 localapi 之前接管，
	// 否则服务拉起时系统环境未注入 MYNET_HOME，会在 loadServiceEnv() 执行前直接 exit(1) 导致 SCM 7009 超时。
	if tryRunAsWindowsService() {
		return
	}

	// 不带 home 直接报错：**不再按 exe 目录猜**。OpenWrt 下可执行在 /usr/sbin，
	// 按 exe 推 home 会得到 /usr/sbin → var/bundle.json、logs、mode.json 全落到错的树里
	// （且是静默的）。服务由 init/launchd/sc 的 env 提供 MYNET_HOME。
	if os.Getenv("MYNET_HOME") == "" {
		fmt.Fprintln(os.Stderr,
			"✗ 未设 MYNET_HOME：服务应由 init/launchd/sc 的 env 提供（export MYNET_HOME=/etc/mynet）。"+
				"（不再按 exe 目录猜 home）")
		os.Exit(1)
	}

	// root 要求是**分模式**的，此前这条提示是模式盲的（对谁都说「无需 root」），
	// 于是节点模式下三件必须特权的事全部静默失败 —— Phase 6 实测撞过：
	//
	//   · console 模式（-console，D-8/D-12）：无 WS、无节点身份、不碰驱动，
	//     确实**不需要 root**。
	//   · 节点模式（配了 MYNET_GATEWAYS）：要 ① 起 gnb（建 tun 需 CAP_NET_ADMIN）
	//     ② apply 写内核路由 ③ 读 gnb.map 拿 peer/流量 —— 而 gnb 以 root 跑、
	//     把 map 建成 0600 root:root，非 root 读到 `open ctl block error`
	//     且 gnb_ctl **仍然 exit 0**（CPI-58/CPI-63）。
	//
	// 不做 fail-fast：mynetd 的核心职责（WS + 拉 bundle + 心跳）确实不需要 root，
	// 整体拒启会打断合法的半特权部署，也会打断守护 V1-10 的 scripts/e2e/bundle_pull.sh
	// （它就是非 root 跑常驻 mynetd）。改为**高声警告 + 每个特权操作各自报明确的权限错**，
	// 生产部署走 deploy/systemd/mynetd.service（root）。
	if os.Geteuid() != 0 {
		if *flagConsole {
			logger.Info("console 模式非 root 运行（D-8/D-12：无 WS、无节点身份、不碰驱动）")
		} else if _, gwSrc, gwErr := utils.ResolveGateways(); gwErr == nil {
			logger.Warn("节点模式下以非 root 运行 —— 隧道生命周期将无法自动管理",
				"gateways_source", gwSrc,
				"后果1", "起不了 gnb（建 tun 需特权）：service start 会失败",
				"后果2", "写不了内核路由：apply 会失败，流量走默认路由不进隧道",
				"后果3", "读不到 gnb.map（0600 root:root）：心跳里 connected_peers/rx/tx 恒 0",
				"处置", "生产用 deploy/systemd/mynetd.service（root）；"+
					"手工跑则 sudo -E，或按 CPI-63 的三个备选方案之一处理")
		} else {
			// 未配 gateways 的纯本机模式：只有 localapi，不碰隧道，不该拿隧道的话术吓人
			logger.Info("非 root 运行（网关未配置，纯本机模式：只有 localapi，不管理隧道）",
				"why", gwErr.Error())
		}
	}

	// 交互/守护（systemd·launchd·手动）：SIGINT/SIGTERM 退出
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	runAgent(ctx)
}

// runAgent 常驻主体：localapi + 心跳 + WS + 隧道恢复。
// ctx 取消时记录隧道状态并收尾 —— Windows 服务 Stop 与 SIGTERM 共用这条。

// parseHostList 逗号分隔的 Allowed Host 白名单（反代域名）。
func parseHostList(s string) []string {
	var out []string
	for _, h := range strings.Split(s, ",") {
		h = strings.TrimSpace(h)
		if h != "" {
			out = append(out, h)
		}
	}
	return out
}

// resolveUpgradeOperatorToken returns the privileged local operator bearer token for
// v2 upgrade/rollback write endpoints. It prefers MYNET_UPGRADE_OPERATOR_TOKEN and
// otherwise persists a 0600 random token under $MYNET_HOME/var/upgrade-operator.token
// for local privileged operators (OpenWrt rpcd, Desktop/Tray shell) without exposing it to WebUI.
func resolveUpgradeOperatorToken() string {
	if tok := strings.TrimSpace(os.Getenv("MYNET_UPGRADE_OPERATOR_TOKEN")); len(tok) >= 32 {
		return tok
	}
	varDir := shared.VarDir()
	if strings.TrimSpace(varDir) == "" {
		return ""
	}
	tokPath := filepath.Join(varDir, "upgrade-operator.token")
	if raw, err := os.ReadFile(tokPath); err == nil {
		if tok := strings.TrimSpace(string(raw)); len(tok) >= 32 {
			return tok
		}
	}
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return ""
	}
	tok := hex.EncodeToString(buf[:])
	_ = os.MkdirAll(varDir, 0700)
	_ = os.WriteFile(tokPath, []byte(tok+"\n"), 0600)
	return tok
}

// resolveAssistantToken returns the local trusted-host bearer token for
// /api/v1/assistant/operations/{confirm,execute,cancel,status}. It prefers
// MYNET_ASSISTANT_OPERATOR_TOKEN and otherwise persists a 0600 random token
// under $MYNET_HOME/var/assistant-operator.token for trusted local hosts
// (Desktop/Tray native shell) without exposing it to WebUI or external MCP.
func resolveAssistantToken() string {
	if tok := strings.TrimSpace(os.Getenv("MYNET_ASSISTANT_OPERATOR_TOKEN")); len(tok) >= 32 {
		return tok
	}
	varDir := shared.VarDir()
	if strings.TrimSpace(varDir) == "" {
		return ""
	}
	tokPath := filepath.Join(varDir, "assistant-operator.token")
	if raw, err := os.ReadFile(tokPath); err == nil {
		if tok := strings.TrimSpace(string(raw)); len(tok) >= 32 {
			return tok
		}
	}
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return ""
	}
	tok := hex.EncodeToString(buf[:])
	_ = os.MkdirAll(varDir, 0700)
	_ = os.WriteFile(tokPath, []byte(tok+"\n"), 0600)
	return tok
}

func runAgent(ctx context.Context) {
	creds.CacheMachineID()
	api := localapi.NewServer(localapi.Config{
		Listen: *flagListen,
		// 反代场景（如 gnb.mynet.club → 本机 8096/8097）需白名单 Host
		AllowedHosts: parseHostList(os.Getenv("MYNET_ALLOWED_HOSTS")),
	})
	// All platforms share read-only status in process. Mutations stay in the executor.
	wireRuntimeStatus(api)
	execStd := execMynetStd
	api.Ops = execMynet
	api.ExecStdin = execMynetWithStdin
	// B2：proxy 状态读写经注入，localapi 不 import shared/config / mynet
	api.ProxyLoad = config.LoadProxyIntent
	api.ProxySave = config.SaveProxyIntent
	api.BeginLegacyGatewayWrite = func() (func(), error) {
		if runtime.GOOS != "linux" {
			return func() {}, nil
		}
		mode, err := config.LoadRuntimeMode("linux", isOpenWrtHost())
		if err != nil {
			return nil, err
		}
		if mode != "gw" {
			return func() {}, nil
		}
		return utils.BeginLegacyGatewayWrite()
	}
	api.ProxySyncPlugin = proxysync.SyncPluginProxyFromPolicy
	api.ProxyPluginExits = proxysync.PluginExits
	egressCache := &egressIPCache{}
	// 本机 UTC 加速开关与配对状态（B2：由组合根注入，localapi 不 import mynet）。
	utcMgr := newUTCManager(ctx)
	api.UTCAction = func(ctx context.Context, a provision.Action) (provision.Outcome, error) {
		pinned := utils.PinMode()
		mode, err := (&config.Store{}).LoadMode()
		if err != nil || !pinned() {
			return provision.Outcome{}, provision.ErrAccount
		}
		return utcMgr.runAction(ctx, api, a, mode, pinned)
	}
	api.UTCStatus = utcMgr.Status
	api.UTCSetEnabled = utcMgr.SetEnabled
	api.UTCSync = utcMgr.Sync
	api.UTCEnrollCSR = utcMgr.GenerateEnrollCSR
	api.UTCEnrollInstall = utcMgr.InstallEnrollBundle
	api.UTCPairs = utcMgr.Pairs
	api.UTCPairIntent = utcMgr.SetPairIntent
	api.UTCPairResult = utcMgr.SetPairIntentResult

	// 本机个人 UTC 加密中转（utc-edge）托管，与 utcd 严格独立。
	utcRelayMgr := newUTCRelayManager(ctx, egressCache)
	api.UTCRelayStatus = utcRelayMgr.Status
	api.UTCRelaySetEnabled = utcRelayMgr.SetEnabled
	api.UTCRelayConfigure = utcRelayMgr.Configure

	// 网关侧 DNS 轻转发器（mynet:1953）后台托管：仅在 Linux 网关且 takeover 模式下运行。
	gwDNSMgr := newGatewayDNSManager(ctx)
	gwDNSMgr.loadIntent = api.ProxyLoad
	isLinuxGateway := func() bool {
		if runtime.GOOS != "linux" {
			return false
		}
		mode, err := config.LoadRuntimeMode("linux", isOpenWrtHost())
		return err == nil && mode == config.RuntimeGW
	}
	gwDNSMgr.isGateway = isLinuxGateway
	api.OnGatewayDNSChanged = gwDNSMgr.TriggerReconcile

	// 静默安全升级管理器：启动看门狗自检（崩溃回滚）+ Local API + 后台巡检。
	upgradeMgr := newUpgradeManager(execMynet, api.TryRunExclusive)
	if rolledBack, why := upgradeMgr.StartupWatchdog(); rolledBack {
		logger.Error("检测到升级后异常并已完成自动回滚，退出进程以便服务管理器拉起旧版", "reason", why)
		os.Exit(1)
	}
	api.UpgradeStatus = upgradeMgr.Status
	api.UpgradeCheck = upgradeMgr.CheckNow
	api.UpgradeCheckAgent = func() (localapi.UpgradeStatusResponse, error) { return upgradeMgr.checkComponent("agent") }
	api.UpgradeCheckComponent = upgradeMgr.checkComponent
	api.UpgradeConfigure = upgradeMgr.Configure
	api.UpgradeRun = upgradeMgr.RunNow
	api.UpgradeClientHello = upgradeMgr.RecordClientHello
	api.DesktopConfirm = confirmDesktopUpdate
	api.UpgradePlan = upgradeMgr.Plan
	api.UpgradeOperatorToken = resolveUpgradeOperatorToken()
	api.SetAssistantToken(resolveAssistantToken())
	api.UpgradeExecuteV2 = upgradeMgr.ExecuteV2
	api.UpgradeStatusV2 = upgradeMgr.StatusV2

	// 托盘「退出应用」：停隧道 + 注销并退出 mynetd（2026-10-28 用户裁定）。
	api.DaemonQuit = newDaemonQuit(func() {
		gwDNSMgr.Stop()
		utcRelayMgr.Stop()
		utcMgr.Stop()
		_, _ = execMynet([]string{"service", "stop"})
	})
	// B2：会话落盘 / 设备指纹 / 稳定机器码经注入，localapi 不 import mynet
	api.DeviceFingerprint = creds.DeviceFingerprint
	api.MachineID = creds.MachineID
	api.PrepareSeparateMachine = creds.PrepareSeparateMachine
	api.SaveLoginSession = func(sess localapi.LoginSession) error {
		return creds.SaveCredential(&sess)
	}

	// Publish callbacks once, before serving requests. A captured endpoint
	// stays tied to its own node group through shutdown.
	type endpoint struct {
		jobs            *lifecycle.Tasks
		client          *backClient
		result          func(string, bool, string, string)
		lastConfigError func() string
	}
	var active atomic.Pointer[endpoint]
	var (
		gwCliMu sync.RWMutex
		gwCli   *transport.Client
	)
	api.GatewayStatus = func() map[string]any {
		cfgErr := ""
		if ep := active.Load(); ep != nil && ep.lastConfigError != nil {
			cfgErr = ep.lastConfigError()
		}
		gwCliMu.RLock()
		cli := gwCli
		gwCliMu.RUnlock()
		if cli != nil {
			st := cli.Status()
			return nodes.BuildGatewayStatus(nodes.GatewayStatusSnapshot{
				Connected:       st.Connected,
				Gateway:         st.Gateway,
				LastConnectedAt: st.LastConnectedAt,
				GatewayError:    st.LastError,
				ConfigError:     cfgErr,
			})
		}
		gwURL := ""
		if gl, _, err := utils.ResolveGateways(); err == nil && len(gl) > 0 {
			gwURL = gl[0]
		}
		return nodes.BuildGatewayStatus(nodes.GatewayStatusSnapshot{
			Connected:    false,
			Gateway:      gwURL,
			GatewayError: "节点身份或网关通道尚未就绪",
			ConfigError:  cfgErr,
		})
	}
	api.RemoteMonitorGet = remoteCommandsAllowed
	api.RemoteMonitorSet = setRemoteCommandsAllowed
	api.CaptureProxyWriteback = func() (localapi.ProxyWritebackFunc, func() bool) {
		ep := active.Load()
		sameMode := utils.PinMode()
		current := func() bool { return active.Load() == ep && sameMode() && (ep == nil || ep.client.inScope()) }
		if ep == nil {
			return nil, current
		}
		return func(policy domain.ProxyPolicy, revision int64) (rev int64, err error) {
			if !current() || !ep.jobs.Do(func(ctx context.Context) {
				var raw []byte
				raw, err = json.Marshal(policy)
				if err != nil {
					return
				}
				var m map[string]any
				if err = json.Unmarshal(raw, &m); err != nil {
					return
				}
				rev, err = ep.client.writeProxyConfig(ctx, m, revision)
			}) {
				return 0, context.Canceled
			}
			return
		}, current
	}
	api.CaptureShareStatus = func() func(bool, bool, string) error {
		ep := active.Load()
		if ep == nil {
			return nil
		}
		return func(running, allowFriends bool, shareName string) (err error) {
			if !ep.jobs.Do(func(parent context.Context) {
				ctx, cancel := context.WithTimeout(parent, 10*time.Second)
				defer cancel()
				err = ep.client.reportShareStatus(ctx, running, allowFriends, shareName)
			}) {
				return context.Canceled
			}
			return
		}
	}
	api.OnResult = func(id string, ok bool, message, source string) {
		if ep := active.Load(); ep != nil {
			ep.jobs.Do(func(context.Context) { ep.result(id, ok, message, source) })
		}
	}
	if err := api.Start(); err != nil {
		logger.Error("localapi 启动失败", "err", err)
		os.Exit(1)
	}
	logger.Info("localapi 已启动", "addr", api.Addr())

	if !*flagOnce {
		go upgradeMgr.Run(ctx)
	}

	// tips-kb 知识库基线：启动时优先用随安装包携带的离线基线落盘（断网可用），随后后台周期从 CTL 刷新。
	// 拉取/校验/合并/缓存在 shared/tipskb；这里只起初始化与刷新循环。
	if seeded, err := tipskb.EnsureBaseline(utils.LocalConfDir(), tipskb.DefaultBundledPath(utils.PrefixDir())); err != nil {
		logger.Warn("随包 tips-kb 离线基线初始化失败", "err", err)
	} else if seeded {
		logger.Info("已从随包基线初始化本地 tips-kb 知识库")
	}
	go func() {
		refresh := func() {
			if err := tipskb.Refresh(ctx, nil, tipskb.CTLBaseURL(), utils.LocalConfDir()); err != nil {
				logger.Warn("ctl tips-kb 刷新失败（保留既有缓存，下轮重拉）", "err", err)
			}
		}
		refresh()
		tick := time.NewTicker(time.Hour)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				refresh()
			}
		}
	}()

	if *flagConsole {
		// D-12：平台态经 gateway /v1/relay；无 WS、无驱动密钥
		<-ctx.Done()
		_ = api.Close()
		return
	}

	// UTC Hub 与 utcd 常驻运行时：受本地 UTC 加速开关（utc_state.json）控制，
	// UTC 加速运行时管理器（仅托管 utcd.conf；默认存在 utcd.conf 时自动启动，--once 不启动）。
	if !*flagOnce {
		migrateRunningProbe(api.TryRunExclusive, execMynet)
		utcMgr.StartIfEnabled()
		defer utcMgr.Stop()
		utcRelayMgr.StartIfEnabled()
		defer utcRelayMgr.Stop()
		go gwDNSMgr.Run(ctx)
		if runtime.GOOS == "linux" {
			go superviseSmartGateway(ctx, isLinuxGateway)
		}
		defer gwDNSMgr.Stop()
	}

	daemon := lifecycle.New(ctx)
	defer daemon.Stop()
	// WS → gateway（C-3 只带 X-Node-Id）。
	// U3：回退链 env → conf/gateways.json → agent.json；都没有则**指因跳过**，不静默。
	if gateways, gwSrc, gwErr := utils.RequireGateways(); gwErr == nil {
		logger.Info("网关已解析", "source", gwSrc, "gateways", gateways)

		// tryNodeFace —— 节点面装配 + transport 启动。mynetd 可能**先于
		// mynet node claim** 启动（服务开机自启 vs 之后装机）：一次性放弃会让
		// transport 永久死（2026-10-30 L3 实测），失败时由外层后台重试到身份就绪。
		//
		// 节点面身份（C-2）：命令结果要签名后才能上报后端，
		// 拉取待执行命令也要签名。读不到 keys/ 时**明确告警**而不是静默降级——
		// 否则症状是「命令下发了但节点毫无反应」，比直接报错难查得多。
		tryNodeFace := func() bool {
			var nodeID string
			config.MigrateLegacyModeFile(utils.GetMyNetHome())
			session := lifecycle.NewSession(daemon.Context(), utils.PinMode())
			jobs := session.Tasks
			defer func() { jobs.Stop(); egressCache.reset() }()
			nodeCtx := jobs.Context()
			current := session.Current
			hb := &heartbeatLoop{ops: execStd}
			inbox := newInboxWake()
			var bundlePullDone <-chan struct{}
			var (
				onResult func(context.Context, commands.Result) ([]byte, error)
				pull     func(context.Context) ([]pendingCommand, error)
				bc       *backClient
			)
			id, idErr := loadNodeIdentity("")
			if idErr != nil {
				logger.Warn("节点面未就绪，命令拉取与结果上报都不可用", "err", idErr)
				return false
			} else {
				nodeID = id.nodeID
				// 节点面 HTTP 走 gateway 的 /v1/relay（后端对节点不可达），支持多网关故障切换、时钟校准与密钥热重载
				if c, err := newBackClientMulti(gateways, id); err != nil {
					logger.Warn("节点面 HTTP 客户端不可用", "err", err)
					return false
				} else {
					c.currentScope = current
					c.onNotify = func(raw json.RawMessage) { api.UpdateNotifications(id.nodeID, raw, current) }
					form, selected := utils.ActiveNodeInfo()
					if form == utils.NodeFormOnline && selected != nodeID {
						return false
					}
					if selected == nodeID {
						c.relay.ProbeDir, _ = utils.NodeRuntimePath(form, nodeID)
					}
					revision := api.BindingRevision()
					confirmed, conflict := c.checkBinding(nodeCtx, creds.MachineID())
					if conflict {
						logger.Warn("设备绑定冲突，已暂停自动连接。请在本地重新绑定或切换配置", "node_id", nodeID)
						if !*flagOnce {
							waitForBindingChange(nodeCtx, func() bool {
								return current() && api.BindingRevision() == revision
							}, time.Second)
						}
						return false
					}
					if !confirmed || !current() {
						logger.Warn("未确认本机配置绑定，暂停自动连接，等待重试")
						return false
					}
					bc = c
					bc.setIdentityReloader(
						func() (*nodeIdentity, error) { return loadNodeIdentity("") },
						func(_, _ string) { jobs.Cancel() },
					)
					pull = func(ctx context.Context) ([]pendingCommand, error) {
						resp, err := bc.pullPendingCommands(ctx)
						if err != nil {
							return nil, err
						}
						return resp.Commands, nil
					}
					// V4-2：心跳走节点面通路（签名 + gateway /v1/relay），并回填后端观测到的出网 IP。
					hb.setReporter(id.nodeID, func(ctx context.Context, sendBody, signBody []byte) error {
						obsIP, err := c.reportHeartbeatWithObserved(ctx, sendBody, signBody)
						if err != nil {
							return err
						}
						if !current() {
							return context.Canceled
						}
						if obsIP = utils.PublicObservation(obsIP); obsIP == "" {
							egressCache.reset()
						} else if changed, prev := egressCache.Update(obsIP); changed {
							logger.Info("观测到节点出网 IP 变化", "node_id", nodeID, "old_ip", prev, "new_ip", obsIP)
						}
						return nil
					})
					// 开机设备信息上报走节点面 PATCH /api/v1/node/deviceinfo（DH+HMAC，无需用户 JWT）。
					hb.setDeviceInfoReporter(func(ctx context.Context, payload map[string]any) error {
						obsIP, err := c.reportDeviceInfo(ctx, payload)
						if err != nil {
							return err
						}
						if !current() {
							return context.Canceled
						}
						if obsIP = utils.PublicObservation(obsIP); obsIP != "" {
							_, _ = egressCache.Update(obsIP)
						}
						return nil
					})
				}
				logger.Info("节点面签名就绪", "node_id", id.nodeID, "keys", "conf/**/keys")
			}

			// report 需要 cli.Send，而 cli 的 Handlers 又需要 dispatcher.Handle——
			// 用后绑闭包解开这个环：闭包只在事件真正到达时才求值，那时 cli 已就绪。
			var cli *transport.Client
			var report func(context.Context, commands.Result) error
			if id != nil {
				onResult = func(_ context.Context, res commands.Result) ([]byte, error) {
					current := bc.currentIdentity()
					if current == nil || current.nodeID != nodeID {
						return nil, context.Canceled
					}
					return current.encodeResult(res)
				}
				report = func(_ context.Context, res commands.Result) error {
					frame, err := onResult(nodeCtx, res)
					if err != nil {
						return err
					}
					if cli == nil {
						return fmt.Errorf("transport 尚未装配，无法上行结果")
					}
					return cli.Send(frame)
				}
			}

			boundExec := func(argv []string) (string, string, error) {
				if !current() {
					return "", "", context.Canceled
				}
				return execStd(argv)
			}
			hb.ops = boundExec
			dispatcher := newEventDispatcher(nodeID, boundExec, pull, report)
			dispatcher.jobs = jobs
			dispatcher.remoteMCP = api.AttachRemoteMCP(nodeCtx, nodeID, current, remoteCommandsAllowed,
				func(ctx context.Context, raw []byte) ([]byte, error) {
					code, body, err := bc.do(ctx, "POST", "/api/v1/node/remote-mcp", raw)
					if err != nil || code != 200 {
						return nil, fmt.Errorf("remote MCP authorization unavailable (%d)", code)
					}
					return body, nil
				})
			if !*flagOnce {
				dispatcher.syncApprovedUTC = func() { utcMgr.refreshApproved(nodeCtx, api, nodeID) }
			}
			// bundle_changed / command_queued 与 connect/config 写面互斥。
			dispatcher.setConfigExclusive(api.TryRunExclusive)
			dispatcher.setDriverRunning(func() bool {
				_, _, err := boundExec([]string{"service", "status"})
				return err == nil
			})
			dispatcher.setWantRunning(currentWantRunning)
			dispatcher.onLifecycleDone = hb.invalidateMetrics

			var store *bundleStore
			// bundle 拉取（V1-10①）：mynetd 负责**拉并落盘**，执行器 mynet 只负责读。
			// 两边路径口径都是 shared.VarDir()，见 bundle.go 的注释。
			if bc != nil {
				store = newBundleStore(bc)
				client := bc
				if !*flagOnce {
					wake := make(chan struct{}, 1)
					dispatcher.friendLANWake = wake
					jobs.Go(func(ctx context.Context) {
						dispatcher.friendLANLoop(ctx, client, store.path, wake)
					})
				}
				dispatcher.setBundleSyncer(func(ctx context.Context) (string, error) {
					return store.Sync(ctx, client.fetchBundle)
				})
			}
			control := lifecycle.Control{
				Session: session,
				Before:  func(context.Context) { inbox.signal(); dispatcher.flushPendingResults() },
				Refresh: dispatcher.catchUpContext,
				After:   func(context.Context) { dispatcher.runCommandPull("ws_reconnect") },
				Changed: func() { dispatcher.Handle("bundle_changed", nil) },
				Other: inbox.events(func(name string, data map[string]string) {
					if bc != nil && bc.relay.ProbeEvent(name) {
						return
					}
					dispatcher.Handle(name, data)
				}),
			}
			var err error
			cli, err = control.Socket(nodeID, gateways, transport.Handlers{
				OnCommand: func(_ context.Context, req commands.Request) commands.Result {
					var result commands.Result
					jobs.Do(func(context.Context) { result = commands.Run(boundExec, req, nodeID) })
					return result
				},
				OnResult: onResult,
			}, func(f string, a ...any) { logger.Info(fmt.Sprintf(f, a...)) })
			if err != nil {
				logger.Error("transport 启动失败", "err", err)
				return false
			}
			if !current() {
				return false
			}

			gwCliMu.Lock()
			gwCli = cli
			gwCliMu.Unlock()
			defer func() {
				jobs.Cancel()
				active.Store(nil)
				gwCliMu.Lock()
				gwCli = nil
				gwCliMu.Unlock()
			}()
			jobs.Go(func(ctx context.Context) {
				ticker := time.NewTicker(time.Second)
				defer ticker.Stop()
				for current() {
					select {
					case <-ticker.C:
					case <-ctx.Done():
						return
					}
				}
			})
			startupOK := false
			if bc != nil {
				active.Store(&endpoint{jobs, bc, localResultReporter(report), dispatcher.projectionFailed.LastError})
				client := bc
				bundlePullDone = control.Start(func(nodeCtx context.Context) {
					ctx, cancel := context.WithTimeout(nodeCtx, bundleSyncTimeout)
					defer cancel()
					status, err := store.Sync(ctx, client.fetchBundle)
					if err != nil {
						logger.Warn("启动拉取 bundle 失败（bundle_changed 事件与下次启动会重试）",
							"err", err, "path", store.path)
						return
					}
					logger.Info("启动拉取 bundle 完成", "status", status, "path", store.path)
					// 启动时也要走一遍完整生命周期，不能只在 bundle_changed 时走。
					//
					// 实测（Phase 6 装成 systemd 服务后）：重启后 gnb 由它自己的单元拉起、
					// tun 接口也在，但 **/32 主机路由丢了** —— tun 重建时内核不会自动
					// 恢复此前 `ip route replace` 加进去的路由。症状与 CPI-62 同形：
					// 接口在、隧道在、ping 100% 丢包。
					//
					// `-once` 时跳过：那是验收用的一次性探针（只验「拉取 + 心跳」），
					// 让它顺手起隧道/改内核路由会污染被测机器的状态。
					if !*flagOnce {
						dispatcher.runBundleLifecycle()
						startupOK = !dispatcher.projectionFailed.Load()
					}
				})
			}

			if *flagOnce {
				hb.beat(nodeCtx)
				if bundlePullDone != nil {
					select {
					case <-bundlePullDone:
					case <-nodeCtx.Done():
					}
				}
				return true
			}

			// 监听本机出口网卡/IP 变更（如 Wi-Fi ↔ 手机热点切换），防抖冷却后触发 gnb 重探测与路由刷新。
			netWatcher := newNetChangeWatcher(func(oldIPs, newIPs []string) {
				logger.Info("检测到本机出口 IP 变更，触发驱动重探测与路由刷新", "old_ips", oldIPs, "new_ips", newIPs)
				ok := api.TryRunExclusive(func() error {
					if !currentWantRunning() {
						logger.Info("网络变更重探测跳过：用户当前处于断开态（want_running=false）")
						return nil
					}
					for _, op := range []string{commands.OpServiceReload, commands.OpRouteUpdate} {
						argv, planned := commands.Plan(commands.Request{Op: op}, "")
						if !planned {
							logger.Warn("网络变更重探测命令规划失败", "op", op)
							continue
						}
						if _, _, err := boundExec(argv); err != nil {
							logger.Warn("网络变更重探测执行失败", "op", op, "argv", argv, "err", err)
						} else {
							logger.Info("网络变更重探测执行成功", "op", op)
						}
					}
					hb.invalidateMetrics()
					return nil
				})
				if !ok {
					logger.Info("网络变更重探测让路：当前存在并发配置写操作")
				}
			})
			jobs.Go(netWatcher.run)

			if bc != nil {
				jobs.Go(func(ctx context.Context) {
					select {
					case <-bundlePullDone:
					case <-ctx.Done():
						return
					}
					if !startupOK || !current() {
						return
					}
					ok := api.TryRunExclusive(func() error {
						if !current() {
							return context.Canceled
						}
						restoreTunnelIfNeeded(
							func(drv string) bool {
								_, _, err := boundExec([]string{"service", "status", drv})
								return err == nil // status 退出码 0 = 在跑
							},
							func(drv string) error {
								_, _, err := boundExec([]string{"service", "start", drv})
								if err == nil {
									hb.invalidateMetrics()
								}
								return err
							},
						)
						return nil
					})
					if !ok {
						logger.Comp("mynetd").Info("跳过启动隧道恢复：有配置写入正在进行，以用户操作为准")
					}

				})
			}
			if bc != nil {
				jobs.Go(func(ctx context.Context) {
					bc.relay.RunProbeSync(ctx, current, func(ctx context.Context, path string, body []byte) error {
						code, _, err := bc.do(ctx, "POST", path, body)
						if err == nil && code != 200 {
							return fmt.Errorf("probe sync HTTP %d", code)
						}
						return err
					})
				})
			}
			session.RunControl(cli, true, inbox.wake, hb.beat)
			return true
		}
		// Never start the next node until all work admitted by the old one has exited.
		if *flagOnce {
			tryNodeFace()
		} else {
			daemon.Go(func(ctx context.Context) {
				for ctx.Err() == nil {
					delay := 15 * time.Second
					if tryNodeFace() {
						delay = time.Second
					}
					select {
					case <-ctx.Done():
						return
					case <-time.After(delay):
					}
				}
			})
		}
	} else {
		// U3：回退链也没有网关 —— 指因，禁止静默（session-pitfalls #16）
		logger.Error("心跳/WS/自动拉 bundle 全部未启动：网关未配置",
			"why", gwErr.Error(),
			"处置", "export MYNET_GATEWAYS=... 或写 $MYNET_HOME/conf/gateways.json 或 conf/agent.json")
	}

	if *flagOnce {
		_ = api.Close()
		return
	}

	<-ctx.Done()
	// 意图不在此覆写：want_running 只由启停动作（执行器 service / localapi 命令面）产生。
	_ = api.Close()
}

// execMynet handles exact read-only queries locally; all mutations use the executor.
func execMynet(argv []string) (any, error) {
	if out, err, ok := nativeStatus(argv); ok {
		return out, err
	}
	return execMynetInternal(argv, "", false)
}

// execMynetWithStdin 携带 stdin 执行 mynet <子命令>，避免敏感凭据进入 argv。
func execMynetWithStdin(argv []string, stdinText string) (map[string]any, error) {
	return execMynetInternal(argv, stdinText, true)
}

func execMynetInternal(argv []string, stdinText string, withStdin bool) (map[string]any, error) {
	bin := mynetBin()
	// service 生命周期命令要等驱动 flock（lifecycleLockTimeout=60s）再执行，
	// 60s 总预算会在「刚拿到锁」时被掐死在 Stop 之后 —— 隧道停在「已断开」。
	// 给 120s：锁等待 + Stop/Start + apply 都装得下。
	ctx, cancel := context.WithTimeout(context.Background(), commands.ExecTimeoutFor(argv))
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, argv...)
	if withStdin {
		cmd.Stdin = strings.NewReader(stdinText)
	}
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	out := map[string]any{
		"argv":   argv,
		"stdout": stdout.String(),
		"stderr": stderr.String(),
	}
	if err != nil {
		out["error"] = err.Error()
		return out, err
	}
	return out, nil
}

func mynetBin() string {
	if v := os.Getenv("MYNET_BIN"); v != "" {
		return v
	}
	// Windows 可执行文件带 .exe —— 只找 "mynet" 会永远 Stat 不到，
	// 于是掉到 PATH 查找；而安装目录通常不在 PATH（V5-2 真机实测）。
	name := utils.ExeName("mynet")
	if exe, err := os.Executable(); err == nil {
		// 同目录 mynet
		cand := filepath.Join(filepath.Dir(exe), name)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return name
}

// heartbeatLoop 组装心跳并上报后端。
//
// 启动或缓存失效后通过 nativeStatus 在进程内采集一次 metrics。
// 稳态心跳复用快照，只更新时间戳。
type heartbeatLoop struct {
	ops func(argv []string) (string, string, error)

	// reporter 与 nodeID 是**后绑**的：hb 在 main 里先创建（纯本机模式也要跑，
	// 保证 system.json 可用），而节点面客户端要等 MYNET_GATEWAYS 与密钥都就绪
	// 才有。用 mutex 保护 —— 绑的时候 goroutine 可能已经在跑，
	// 裸字段就是数据竞争（go test -race 会直接报）。
	mu                 sync.Mutex
	nodeID             string
	reporter           func(ctx context.Context, sendBody, signBody []byte) error
	deviceInfoReporter func(ctx context.Context, payload map[string]any) error
	deviceInfoSent     bool
	pendingDeviceInfo  map[string]any // retry the same startup snapshot within this node session

	// metricsCached / metricsReady：启动采集结果。ready 后 beat 不再碰 ops。
	metricsCached string
	metricsReady  bool
}

// setReporter 绑上上报通道。未绑时 beat 只采集不上报（纯本机模式）。
func (h *heartbeatLoop) setReporter(nodeID string, f func(context.Context, []byte, []byte) error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.nodeID = nodeID
	h.reporter = f
}

// setDeviceInfoReporter 绑上节点面开机 deviceinfo 上报通道（DH+HMAC，无需用户 JWT）。
func (h *heartbeatLoop) setDeviceInfoReporter(f func(context.Context, map[string]any) error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.deviceInfoReporter = f
}

func (h *heartbeatLoop) getReporter() (string, func(context.Context, []byte, []byte) error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.nodeID, h.reporter
}

// invalidateMetrics 标记启动采集缓存失效，使下一拍心跳重新采集一次最新的
// vpn_interfaces 运行态（仅在隧道启停/配置重载时触发，稳态仍保持 0 次 exec）。
func (h *heartbeatLoop) invalidateMetrics() {
	h.mu.Lock()
	h.metricsReady = false
	h.mu.Unlock()
}

func (h *heartbeatLoop) beat(ctx context.Context) {
	// 启动采一次，之后纯存活：不再 exec mynet（用户裁定 2026-10-15）。
	// 首采失败则本拍放弃、下一拍重试 —— 「启动时拿到必要信息」为止，之后冻结。
	h.mu.Lock()
	ready, cached := h.metricsReady, h.metricsCached
	devReporter, devSent, payload := h.deviceInfoReporter, h.deviceInfoSent, h.pendingDeviceInfo
	h.mu.Unlock()

	var snap *shared.SystemSnapshot
	stdout := cached
	if !ready {
		out, stderr, err := h.ops([]string{"metrics", "--json"})
		if err != nil {
			logger.Error("heartbeat 采集失败", "err", err, "stderr", strings.TrimSpace(stderr))
			return
		}
		stdout = out
		// 本机态也保证 system.json 可用 —— 缺了就地跑 detector，
		// 否则 apply --auto 读不到 system.json、路由装不全（启动漏 apply 的根因之一）。
		// 同样只在启动时做，后续拍不碰 mynet。
		var snapErr error
		snap, snapErr = shared.ReadSnapshot(shared.DefaultSnapshotPath())
		if snapErr != nil {
			if _, _, dErr := h.ops([]string{"detector"}); dErr != nil {
				logger.Warn("system.json 缺失且 detector 失败", "err", dErr)
			} else {
				logger.Info("system.json 缺失，已自动跑 detector")
				snap, _ = shared.ReadSnapshot(shared.DefaultSnapshotPath())
			}
		}
		h.mu.Lock()
		h.metricsCached = stdout
		h.metricsReady = true
		h.mu.Unlock()
		logger.Info("heartbeat 首次采集完成，后续拍只发存活心跳（不再调 mynet）")
	}

	// Generate device information once per node session, even when the first
	// upload fails or the reporter becomes available after the first heartbeat.
	if !devSent && devReporter != nil {
		if payload == nil {
			if ready {
				snap, _ = shared.ReadSnapshot(shared.DefaultSnapshotPath())
			}
			payload = buildStartupDeviceInfo(snap)
		}
		err := devReporter(ctx, payload)
		h.mu.Lock()
		if err == nil {
			h.deviceInfoSent = true
			h.pendingDeviceInfo = nil
		} else if !h.deviceInfoSent {
			h.pendingDeviceInfo = payload
		}
		h.mu.Unlock()
		if err != nil {
			logger.Warn("开机节点面 deviceinfo 上报失败（不影响心跳）", "err", err)
		} else {
			logger.Info("开机设备信息已通过节点面安全通道上报")
		}
	}

	// 上报（V4-2）。
	nodeID, report := h.getReporter()
	if report == nil {
		return // 纯本机模式（未配 MYNET_GATEWAYS，或节点面密钥未就绪）
	}
	if strings.TrimSpace(stdout) == "" {
		logger.Warn("heartbeat metrics 无输出，跳过本次上报", "node_id", nodeID)
		return
	}
	// 上次 HTTP 观测值不能作为本机独立测得的 WAN 地址回填。
	sendBody, signBody, err := heartbeatBodies(nodeID, stdout)
	if err != nil {
		logger.Error("heartbeat 组装失败", "node_id", nodeID, "err", err)
		return
	}
	if err := report(ctx, sendBody, signBody); err != nil {
		logger.Error("heartbeat 上报失败", "node_id", nodeID, "err", err)
		return
	}
	logger.Debug("heartbeat 已上报", "node_id", nodeID, "bytes", len(sendBody), "live", ready)
}

// execMynetStd 适配 commands.Executor 签名
func execMynetStd(argv []string) (string, string, error) {
	out, err := execMynet(argv)
	if err != nil {
		return "", "", err
	}
	m, _ := out.(map[string]any)
	stdout, _ := m["stdout"].(string)
	stderr, _ := m["stderr"].(string)
	return stdout, stderr, nil
}
