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
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mynet-club/mynet_agent/mynetd"
	"github.com/mynet-club/mynet_agent/mynetd/commands"
	"github.com/mynet-club/mynet_agent/mynetd/localapi"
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
	api := localapi.NewServer(localapi.Config{
		Listen: *flagListen,
		// 反代场景（如 gnb.mynet.club → 本机 8096/8097）需白名单 Host
		AllowedHosts: parseHostList(os.Getenv("MYNET_ALLOWED_HOSTS")),
	})
	// 全平台（含 OpenWrt 23.05/24.10/25.12）统一走 Go 执行器 exec mynet，已全面弃用 Lua 执行器。
	execStd := execMynetStd
	api.Ops = execMynet
	// B2：proxy 状态读写经注入，localapi 不 import shared/config / mynet
	api.ProxyLoad = config.LoadProxyIntent
	api.ProxySave = config.SaveProxyIntent
	api.ProxySyncPlugin = func(p *domain.ProxyPolicy) error {
		return proxysync.SyncPluginProxyFromPolicy(p)
	}
	// 出口实际生效值在插件壳里（intent 允许为空），界面需要它才不会误报未选中
	api.ProxyPluginExits = func() ([]domain.ProxyExit, int, error) {
		pc, err := proxysync.LoadPluginProxyConfig()
		if err != nil {
			return nil, 0, err
		}
		return pc.Exits, pc.MaxExits, nil
	}
	egressCache := &egressIPCache{}
	// 本机 UTC 加速开关与配对状态（B2：由组合根注入，localapi 不 import mynet）。
	utcMgr := newUTCManager(ctx)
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
		return creds.SaveCredential(&creds.Credential{
			UserID:            sess.UserID,
			UserEmail:         sess.UserEmail,
			Token:             sess.Token,
			RefreshToken:      sess.RefreshToken,
			MachineID:         sess.MachineID,
			DeviceFingerprint: sess.DeviceFingerprint,
			TenantID:          sess.TenantID,
			CreatedAt:         sess.CreatedAt,
			AuthExpiresAt:     sess.AuthExpiresAt,
			RefreshExpiresAt:  sess.RefreshExpiresAt,
		})
	}

	var (
		gwCliMu sync.RWMutex
		gwCli   *transport.Client
	)
	api.GatewayStatus = func() map[string]any {
		gwCliMu.RLock()
		cli := gwCli
		gwCliMu.RUnlock()
		if cli != nil {
			st := cli.Status()
			return map[string]any{
				"connected":         st.Connected,
				"gateway":           st.Gateway,
				"last_connected_at": st.LastConnectedAt,
				"last_error":        st.LastError,
			}
		}
		gwURL := ""
		if gl, _, err := utils.ResolveGateways(); err == nil && len(gl) > 0 {
			gwURL = gl[0]
		}
		return map[string]any{
			"connected":  false,
			"gateway":    gwURL,
			"last_error": "节点身份或网关通道尚未就绪",
		}
	}
	api.RemoteMonitorGet = remoteCommandsAllowed
	api.RemoteMonitorSet = setRemoteCommandsAllowed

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

	// 双轨/回写：即使未设 MYNET_GATEWAYS，也按 conf/agent.json 装配 ProxyWriteback，
	// 否则 WebUI 改 proxy 永远 dirty（回写回调为 nil）。
	// U3：网关走统一回退链（env → conf/gateways.json → agent.json），不再只认环境变量。
	if api.ProxyWriteback == nil {
		if id, idErr := loadNodeIdentity(""); idErr == nil {
			gwURL := ""
			if gl, _, gwErr := utils.ResolveGateways(); gwErr == nil && len(gl) > 0 {
				gwURL = gl[0]
			}
			if gwURL != "" {
				if c, cErr := newBackClient(gwURL, id); cErr == nil {
					api.ProxyWriteback = func(policy domain.ProxyPolicy, revision int64) (int64, error) {
						raw, err := json.Marshal(policy)
						if err != nil {
							return 0, err
						}
						var m map[string]any
						if err := json.Unmarshal(raw, &m); err != nil {
							return 0, err
						}
						return c.writeProxyConfig(context.Background(), m, revision)
					}
					api.ShareStatusWriteback = func(running, allowFriends bool, shareName string) error {
						ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
						defer cancel()
						if err := c.reportShareStatus(ctx, running, allowFriends, shareName); err != nil {
							logger.Warn("上报本机共享状态失败（心跳将兜底同步）", "err", err)
							return err
						}
						return nil
					}
					logger.Info("proxy 回写已装配", "gw", gwURL)
				} else {
					logger.Warn("proxy 回写未装配：backClient", "err", cErr)
				}
			} else {
				logger.Warn("proxy 回写未装配：网关未配置（见 ResolveGateways 回退链）")
			}
		} else {
			logger.Warn("proxy 回写未装配：无节点身份", "err", idErr)
		}
	}

	if *flagConsole {
		// D-12：平台态经 gateway /v1/relay；无 WS、无驱动密钥
		<-ctx.Done()
		_ = api.Close()
		return
	}

	// UTC Hub 与 utcd 常驻运行时：受本地 UTC 加速开关（utc_state.json）控制，
	// UTC 加速运行时管理器（仅托管 utcd.conf；默认存在 utcd.conf 时自动启动，--once 不启动）。
	if !*flagOnce {
		utcMgr.StartIfEnabled()
		defer utcMgr.Stop()
		utcRelayMgr.StartIfEnabled()
		defer utcRelayMgr.Stop()
		go gwDNSMgr.Run(ctx)
		defer gwDNSMgr.Stop()
	}

	// S3-1：心跳组装 + 命令分派 + WS 长连接。
	// ops 用 execMynetStd（直接给 stdout 字符串），省掉在 beat 里再拆 map。
	// ⚠️ 这里只**创建**不启动 —— 启动放在下面节点面客户端装配完之后，
	// 否则 `--once`（专门用来调试上报的模式）会在 reporter 还没绑上时就跑完，
	// 表现为「采了但没上报」，而这恰恰是最难查的一种静默失败。
	hb := &heartbeatLoop{ops: execStd, egressIP: egressCache}

	// 启动拉取 bundle 的完成信号，给 `-once` 与启动隧道恢复协调顺序用。
	var bundlePullDone chan struct{}
	bindingReady := make(chan struct{})

	// WS → gateway（C-3 只带 X-Node-Id）。
	// U3：回退链 env → conf/gateways.json → agent.json；都没有则**指因跳过**，不静默。
	if gateways, gwSrc, gwErr := utils.RequireGateways(); gwErr == nil {
		logger.Info("网关已解析", "source", gwSrc, "gateways", gateways)
		overrideID := os.Getenv("MYNET_NODE_ID")

		// tryNodeFace —— 节点面装配 + transport 启动。mynetd 可能**先于
		// mynet node claim** 启动（服务开机自启 vs 之后装机）：一次性放弃会让
		// transport 永久死（2026-10-30 L3 实测），失败时由外层后台重试到身份就绪。
		//
		// 节点面身份（C-2）：命令结果要签名后才能上报后端，
		// 拉取待执行命令也要签名。读不到 keys/ 时**明确告警**而不是静默降级——
		// 否则症状是「命令下发了但节点毫无反应」，比直接报错难查得多。
		tryNodeFace := func() bool {
			nodeID := overrideID
			nodeCtx, stopNode := context.WithCancel(ctx)
			launched := false
			defer func() {
				if !launched {
					stopNode()
				}
			}()
			var (
				onResult func(context.Context, commands.Result) ([]byte, error)
				pull     func(context.Context) ([]pendingCommand, error)
				bc       *backClient
			)
			id, idErr := loadNodeIdentity("")
			if idErr != nil {
				logger.Warn("节点面未就绪，命令拉取与结果上报都不可用", "err", idErr)
				if nodeID == "" {
					return false // 无 NodeID 起不了 transport —— 交给外层重试
				}
			} else {
				nodeID = id.nodeID
				// 节点面 HTTP 走 gateway 的 /v1/relay（后端对节点不可达），支持多网关故障切换、时钟校准与密钥热重载
				if c, err := newBackClientMulti(gateways, id); err != nil {
					logger.Warn("节点面 HTTP 客户端不可用", "err", err)
					return false
				} else {
					if !c.bindingMatches(ctx, creds.MachineID()) {
						logger.Warn("未确认本机配置绑定，暂停自动连接，等待重试")
						return false
					}
					bc = c
					bc.setIdentityReloader(
						func() (*nodeIdentity, error) { return loadNodeIdentity("") },
						func(_, _ string) { stopNode(); hb.setReporter("", nil); hb.setDeviceInfoReporter(nil) },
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
						if changed, prev := egressCache.Update(obsIP); changed {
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
						if obsIP != "" {
							_, _ = egressCache.Update(obsIP)
						}
						return nil
					})
					// T8：WebUI 改 proxy 后回写云端权威（同一签名通路）
					api.ProxyWriteback = func(policy domain.ProxyPolicy, revision int64) (int64, error) {
						raw, err := json.Marshal(policy)
						if err != nil {
							return 0, err
						}
						var m map[string]any
						if err := json.Unmarshal(raw, &m); err != nil {
							return 0, err
						}
						return c.writeProxyConfig(context.Background(), m, revision)
					}
					api.ShareStatusWriteback = func(running, allowFriends bool, shareName string) error {
						ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
						defer cancel()
						if err := c.reportShareStatus(ctx, running, allowFriends, shareName); err != nil {
							logger.Warn("上报本机共享状态失败（心跳将兜底同步）", "err", err)
							return err
						}
						return nil
					}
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
				if err := nodeCtx.Err(); err != nil {
					return "", "", err
				}
				return execStd(argv)
			}
			dispatcher := newEventDispatcher(nodeID, boundExec, pull, report)
			if !*flagOnce {
				dispatcher.syncApprovedUTC = func() { utcMgr.refreshApproved(api, nodeID) }
			}
			// bundle_changed / command_queued 与 connect/config 写面互斥。
			dispatcher.setConfigExclusive(api.TryRunExclusive)
			dispatcher.setDriverRunning(func() bool {
				_, _, err := execStd([]string{"service", "status"})
				return err == nil
			})
			dispatcher.setWantRunning(currentWantRunning)
			dispatcher.onLifecycleDone = hb.invalidateMetrics

			// E-4：Lua 经 /api/v1/command-result 回报的结果，必须接到 report
			// 才能经 WS 上报后端。此前这里没接，结果进了 mynetd 就被丢掉。
			api.OnResult = localResultReporter(report)

			// bundle 拉取（V1-10①）：mynetd 负责**拉并落盘**，执行器 mynet 只负责读。
			// 两边路径口径都是 shared.VarDir()，见 bundle.go 的注释。
			if bc != nil {
				store := newBundleStore(bc)
				client := bc
				dispatcher.setBundleSyncer(func(ctx context.Context) (string, error) {
					return store.Sync(ctx, client.fetchBundle)
				})
				// 启动即拉一次。否则新装节点要等后端广播 bundle_changed 才有配置，
				// 在那之前跑任何 refresh-* 都是「读 bundle 失败: no such file」。
				// 放 goroutine：拉取失败不该拖住 daemon 启动（后端暂时不可达是常态）。
				bundlePullDone = make(chan struct{})
				done := bundlePullDone
				go func() {
					defer close(done)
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
					}
				}()
			}

			var err error
			cli, err = transport.New(transport.Config{
				Gateways: gateways,
				NodeID:   nodeID,
			}, transport.Handlers{
				OnCommand: func(_ context.Context, req commands.Request) commands.Result {
					return commands.Run(boundExec, req, nodeID)
				},
				// 每次连上（含重连）先补发断线期间未上报的命令结果，再补拉 bundle 与待执行命令：
				// 断线窗口里后端推的事件不会补发，这是 WS 链路唯一的追平机会。
				OnConnect: func(context.Context) {
					dispatcher.flushPendingResults()
					dispatcher.catchUpBundle()
					dispatcher.runCommandPull("ws_reconnect")
				},
				OnEvent:  dispatcher.Handle,
				OnResult: onResult,
			}, func(f string, a ...any) { logger.Info(fmt.Sprintf(f, a...)) })
			if err != nil {
				logger.Error("transport 启动失败", "err", err)
				return false
			}
			gwCliMu.Lock()
			gwCli = cli
			gwCliMu.Unlock()
			cli.SetDialer(transport.WebSocketDialer)
			if bc != nil {
				close(bindingReady)
			}
			launched = true
			go func() { defer stopNode(); _ = cli.Run(nodeCtx) }()
			return true
		}
		if !tryNodeFace() && !*flagOnce {
			// 身份稍后才出现（claim 在启动后执行）——后台重试直到装配成功。
			go retryNodeFace(ctx, 15*time.Second, tryNodeFace, func(f string, a ...any) {
				logger.Info(fmt.Sprintf(f, a...))
			})
		}
	} else {
		// U3：回退链也没有网关 —— 指因，禁止静默（session-pitfalls #16）
		logger.Error("心跳/WS/自动拉 bundle 全部未启动：网关未配置",
			"why", gwErr.Error(),
			"处置", "export MYNET_GATEWAYS=... 或写 $MYNET_HOME/conf/gateways.json 或 conf/agent.json")
	}

	// 启动心跳。放在节点面客户端装配**之后**（理由见上面 hb 创建处）：
	// reporter 绑好了再跑，`--once` 才能真的验到上报。
	if *flagOnce {
		hb.beat(ctx)
		// ⚠️ 必须等启动拉取结束再退出。启动拉取跑在 goroutine 里（上面），
		// 而 -once 做完心跳就 return —— 于是它可能在拉取完成前就退出。
		// 实测：同一条命令在两台机器上，一台 var/bundle.json 落盘了、
		// 另一台 var/ 全空，**两边退出码都是 0、日志里都没有错误** ——
		// 纯粹的静默失败，而 -once 恰恰是验收脚本用来当一次性探针的。
		// scripts/e2e/bundle_pull.sh 此前靠 `-once` 后 `sleep 1` 糊这个竞态，
		// 且它的 `before == after` 分支在「拉取根本没发生」时也会判过。
		if bundlePullDone != nil {
			select {
			case <-bundlePullDone:
			case <-time.After(bundleSyncTimeout):
				logger.Warn("--once: 等启动拉取超时，bundle 可能未落盘")
			}
		}
		// --once 的语义是「只探测一次心跳就退出」（见上面 flag 的说明）。
		// 此前它 beat 完仍会掉到 <-ctx.Done() 常驻不退，与说明不符 ——
		// 做全链路验证时只能 sleep + kill，脚本里没法当一次性探针用。
		// return 会触发 defer cancel()，WS 与 localapi 随之收尾。
		_ = api.Close()
		return
	}
	go hb.run(ctx)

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
				if _, err := execMynet(argv); err != nil {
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
	go netWatcher.run(ctx)

	// 随 mynetd 恢复隧道：按启停意图（shared/tunnelstate）+ agent.json 开关。
	// 判活（已在跑）问执行器 `mynet service status` 退出码，mynetd 不做 pid/kill -0（B2）。
	go func() {
		select {
		case <-bindingReady:
		case <-ctx.Done():
			return
		}
		// 先等启动 bundle 拉取完成（上限 10s），避免与启动 runBundleLifecycle 撞车。
		if bundlePullDone != nil {
			select {
			case <-bundlePullDone:
			case <-time.After(10 * time.Second):
			case <-ctx.Done():
				return
			}
		} else {
			time.Sleep(2 * time.Second)
		}
		// 启动恢复也是**写节点状态**（拉起 gnb|wg），必须与 HTTP 写面互斥：
		// 否则它与 LuCI/面板的 config 写并发时会同抢驱动 → 双 gnb 一类问题（O7 并发护序）。
		// 尽力而为：拿不到锁（用户正在写）就跳过，以用户操作为准。
		ok := api.TryRunExclusive(func() error {
			restoreTunnelIfNeeded(
				func(drv string) bool {
					_, err := execMynet([]string{"service", "status", drv})
					return err == nil // status 退出码 0 = 在跑
				},
				func(drv string) error {
					_, err := execMynet([]string{"service", "start", drv})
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
	}()

	<-ctx.Done()
	// 意图不在此覆写：want_running 只由启停动作（执行器 service / localapi 命令面）产生。
	_ = api.Close()
}

// execMynet 命令分派：全平台统一 exec mynet <子命令>。
func execMynet(argv []string) (any, error) {
	bin := mynetBin()
	// service 生命周期命令要等驱动 flock（lifecycleLockTimeout=60s）再执行，
	// 60s 总预算会在「刚拿到锁」时被掐死在 Stop 之后 —— 隧道停在「已断开」。
	// 给 120s：锁等待 + Stop/Start + apply 都装得下。
	ctx, cancel := context.WithTimeout(context.Background(), commands.ExecTimeoutFor(argv))
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, argv...)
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
// 采集只在**启动时**走一次执行器（`mynet metrics --json`），把快照缓存下来；
// 后续每一拍只用缓存重打时间戳发「存活」心跳，**不再 exec mynet**（2026-10-15
// 用户裁定：mynetd 是纯通信层，常驻路径不背系统采集）。
//
// ⚠️ 采集在**执行器**里（mynet 二进制）—— AGENTS.md §1.2：mynetd 不含探测解析。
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
	egressIP           *egressIPCache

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

func (h *heartbeatLoop) run(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	h.beat(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			h.beat(ctx)
		}
	}
}

func (h *heartbeatLoop) beat(ctx context.Context) {
	// 启动采一次，之后纯存活：不再 exec mynet（用户裁定 2026-10-15）。
	// 首采失败则本拍放弃、下一拍重试 —— 「启动时拿到必要信息」为止，之后冻结。
	h.mu.Lock()
	ready, cached := h.metricsReady, h.metricsCached
	devReporter, devSent := h.deviceInfoReporter, h.deviceInfoSent
	h.mu.Unlock()

	var stdout string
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
		snap, snapErr := shared.ReadSnapshot(shared.DefaultSnapshotPath())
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
		// 设备信息仅开机上报一次：走节点面 PATCH /api/v1/node/deviceinfo（DH+HMAC，不依赖用户 JWT）。
		if !devSent && devReporter != nil {
			payload := buildStartupDeviceInfo(snap)
			if err := devReporter(ctx, payload); err != nil {
				logger.Warn("开机节点面 deviceinfo 上报失败（不影响心跳）", "err", err)
			} else {
				h.mu.Lock()
				h.deviceInfoSent = true
				h.mu.Unlock()
				logger.Info("开机设备信息已通过节点面安全通道上报")
			}
		}
		logger.Info("heartbeat 首次采集完成，后续拍只发存活心跳（不再调 mynet）")
	} else {
		stdout = cached
		// 若启动首拍时节点面身份尚未就绪，待绑定后补报一次开机设备信息（仅一次）。
		if !devSent && devReporter != nil {
			snap, _ := shared.ReadSnapshot(shared.DefaultSnapshotPath())
			payload := buildStartupDeviceInfo(snap)
			if err := devReporter(ctx, payload); err == nil {
				h.mu.Lock()
				h.deviceInfoSent = true
				h.mu.Unlock()
				logger.Info("开机设备信息已补报完成")
			}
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
	// heartbeatBodiesWithWAN 每次打新 timestamp / last_active_at，并携带非阻塞缓存的出网 IP。
	wanIP := h.egressIP.Get()
	sendBody, signBody, err := heartbeatBodiesWithWAN(nodeID, stdout, wanIP)
	if err != nil {
		logger.Error("heartbeat 组装失败", "node_id", nodeID, "err", err)
		return
	}
	if err := report(ctx, sendBody, signBody); err != nil {
		logger.Error("heartbeat 上报失败", "node_id", nodeID, "err", err)
		return
	}
	logger.Debug("heartbeat 已上报", "node_id", nodeID, "bytes", len(sendBody), "live", ready, "wan_ip", wanIP)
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
