// Package commands — D-6 内化原 `bin/mynet` 的五条命令链。
//
// 旧 conf/command.linux.json 把 refresh-routes / refresh-address 等写成
// 外部 exec；现改为 mynetd 分派 → 执行器 mynet 的结构化子命令，
// mynet 降级为可选运维 CLI（人手敲），daemon 不再依赖 bin/mynet 路径。
package commands

import "time"

// ExecTimeoutFor 按命令选执行超时。
//
// 默认 60s 够用；但 `service start|stop|reload` 要先等驱动生命周期锁
// （flock，lifecycleLockTimeout=60s）再执行 Stop/Start + apply ——
// 60s 总预算会在「刚拿到锁」时被掐死，且 SIGKILL 可能落在 Stop 之后，
// 隧道就停在「已断开」（2026-10-17 实测）。这类给 120s。
func ExecTimeoutFor(argv []string) time.Duration {
	if len(argv) > 0 && argv[0] == "update" {
		return 15 * time.Minute
	}
	if len(argv) >= 2 && argv[0] == "share" && argv[1] == "mount" {
		return 110 * time.Second
	}
	if len(argv) >= 2 && argv[0] == "service" {
		switch argv[1] {
		case "start", "stop", "reload", "restart", "migrate-probe":
			return 120 * time.Second
		}
	}
	return 60 * time.Second
}

// Request 是一条待执行的指令（来自 WS / 本机 API）。
type Request struct {
	ID   string            `json:"id"`
	Op   string            `json:"op"`             // 见 Op* 常量
	Args map[string]string `json:"args,omitempty"` // node_id / vpn_type / generation …
}

// Result 执行结果，经 WS 上报后端。
type Result struct {
	ID      string `json:"id"`
	OK      bool   `json:"ok"`
	Stdout  string `json:"stdout,omitempty"`
	Stderr  string `json:"stderr,omitempty"`
	Error   string `json:"error,omitempty"`
	Elapsed int64  `json:"elapsed_ms"`
}

// 五条命令链（原 command.linux.json 中 command=bin/mynet 的项）
const (
	OpRefreshRoutesGnb  = "gnb.refresh.route"   // mynet refresh-routes --auto
	OpRefreshAddressGnb = "gnb.refresh.address" // mynet refresh-address --auto
	OpRefreshRoutesWG   = "wg.refresh.route"    // + --vpn-type wireguard
	OpRefreshAddressWG  = "wg.refresh.address"
	OpRouteRefresh      = "route.refresh" // 同 refresh-routes
	OpRouteUpdate       = "route.update"  // mynet apply（L6 写入）
	OpNodeRefresh       = "node.refresh"
	OpNodeUpdate        = "node.update"
	OpDetector          = "detector"
	OpMetrics           = "metrics"
	OpServiceStart      = "service.start"
	OpServiceStop       = "service.stop"
	OpServiceReload     = "service.reload"

	// utc.coordinate — restricted UTC pair coordination. The request selects only
	// action/scope/pair and plan content. Installed binaries, configuration
	// directories and trust roots are resolved by the executor, never by args.
	OpUTCCoordinate = "utc.coordinate"
)

// plugin.proxy.* —— 新线代理插件（取代已下架的 mynet_proxy CLI）。
// mynetd 只翻译成执行器 argv（`mynet plugin proxy …`）；系统能力在执行器。
// 旧 `plugin.proxy.reload`（mynet_proxy 域）仍拒，勿与本组混淆。
const (
	OpPluginProxyStart   = "plugin.proxy.start"   // plugin enable proxy
	OpPluginProxyStop    = "plugin.proxy.stop"    // plugin disable proxy
	OpPluginProxyRestart = "plugin.proxy.restart" // plugin apply proxy
	OpPluginProxyStatus  = "plugin.proxy.status"  // plugin status proxy
)

// Executor 执行器接口：桌面 exec mynet；OpenWrt 装配时换 lua。
type Executor func(argv []string) (stdout, stderr string, err error)

// Plan 把结构化 Op 展开成执行器 argv。
// 不在此处做系统能力——只做「翻译」。
func Plan(req Request, nodeID string) ([]string, bool) {
	nid := req.Args["node_id"]
	if nid == "" {
		nid = nodeID
	}
	vpn := req.Args["vpn_type"]

	switch req.Op {
	case OpRefreshRoutesGnb, OpRouteRefresh:
		argv := []string{"refresh-routes", "--auto"}
		if nid != "" {
			argv = append(argv, "--node-id", nid)
		}
		return argv, true
	case OpRefreshRoutesWG:
		argv := []string{"refresh-routes", "--auto", "--vpn-type", "wireguard"}
		if nid != "" {
			argv = append(argv, "--node-id", nid)
		}
		return argv, true
	case OpRefreshAddressGnb:
		return []string{"refresh-address", "--auto"}, true
	case OpRefreshAddressWG:
		return []string{"refresh-address", "--auto", "--vpn-type", "wireguard"}, true
	case OpRouteUpdate:
		argv := []string{"apply"}
		if p := req.Args["plan"]; p != "" {
			argv = append(argv, p)
		} else {
			// 没给 plan 就从 bundle 现生成（`mynet apply --auto`）。
			// 守护进程走这条路：bundle_changed 之后要「刷配置 → 起驱动 → 装路由」
			// 一条龙，中间不该出现临时 plan 文件。
			argv = append(argv, "--auto")
		}
		return argv, true
	case OpUTCCoordinate:
		return planUTCCoordinate(req)
	case OpNodeRefresh, OpNodeUpdate:
		// ⚠️ 是 refresh-**config**，不是 refresh-nodes。执行器的 refresh 域只有
		// routes|address|config|keys（mynet/cmd_refresh.go:43-55），此前这里写的
		// "refresh-nodes" 从来不存在 → 一律「未知 refresh 域: nodes」退出码 2。
		// 而 bundle_changed 恰恰映射到本 Op，于是「配置包变更 → 刷新节点配置」
		// 这条链**始终以失败收尾**，且失败信息看起来像执行器坏了而不是映射错了。
		// 语义依据：spec/unified-platform-architecture.md:741 —— node.refresh 的
		// 职责就是写 node.conf（驱动原生节点配置），即 refresh-config 做的事。
		// 守护见 backmap_test.go 的 TestPlanRefreshDomainsExistInExecutor。
		argv := []string{"refresh-config", "--auto"}
		if nid != "" {
			argv = append(argv, "--node-id", nid)
		}
		_ = vpn
		return argv, true
	case OpDetector:
		return []string{"detector", "--json"}, true
	case OpMetrics:
		return []string{"metrics", "--json"}, true
	case OpServiceStart:
		return serviceArgv("start", req.Args["name"]), true
	case OpServiceStop:
		return serviceArgv("stop", req.Args["name"]), true
	case OpServiceReload:
		return serviceArgv("reload", req.Args["name"]), true
	case OpPluginProxyStart:
		return []string{"plugin", "enable", "proxy"}, true
	case OpPluginProxyStop:
		return []string{"plugin", "disable", "proxy"}, true
	case OpPluginProxyRestart:
		return []string{"plugin", "apply", "proxy"}, true
	case OpPluginProxyStatus:
		return []string{"plugin", "status", "proxy"}, true
	default:
		return nil, false
	}
}

// serviceArgv 拼 `mynet service <action> [name]`。
//
// ⚠️ name 为空时**必须整个省略**，不能拼一个空串：执行器的 cmdService 用
// `len(args) >= 2` 判断「有没有显式给驱动名」，给了空串会被当成
// 「指定了一个叫 "" 的驱动」→ 报「未知驱动: 」，而不是走
// 「从 bundle 的 driver 字段取」那条路。守护进程正是靠省略来让它自动取。
func serviceArgv(action, name string) []string {
	argv := []string{"service", action}
	if name != "" {
		argv = append(argv, name)
	}

	return argv
}

// Run 翻译并执行一条指令。
func Run(ex Executor, req Request, nodeID string) Result {
	argv, ok := Plan(req, nodeID)
	if !ok {
		return Result{ID: req.ID, OK: false, Error: "unknown op: " + req.Op}
	}
	start := time.Now()
	stdout, stderr, err := ex(argv)
	res := Result{
		ID:      req.ID,
		Stdout:  stdout,
		Stderr:  stderr,
		OK:      err == nil,
		Elapsed: time.Since(start).Milliseconds(),
	}
	if err != nil {
		res.Error = err.Error()
	}
	return res
}

// planUTCCoordinate translates the restricted UTC op. Only action, scope, pair
// and plan content are accepted; install/trust/binary args are never read.
func planUTCCoordinate(req Request) ([]string, bool) {
	action := req.Args["action"]
	argv := []string{"utc", "coordinate", action}
	switch action {
	case "run":
		plan := req.Args["plan_json"]
		if plan == "" || len(plan) > 131072 {
			return nil, false
		}
		argv = append(argv, "--plan-json", plan)
	case "resume", "status":
		scope, pair := req.Args["scope"], req.Args["pair"]
		if scope == "" || pair == "" {
			return nil, false
		}
		argv = append(argv, "--scope", scope, "--pair", pair)
	default:
		return nil, false
	}
	return argv, true
}
