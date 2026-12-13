package mynet

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/upgrade"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

type updateCLIOptions struct {
	dryRun        bool
	checkOnly     bool
	silent        bool
	allowUnsigned bool
	rollback      bool
	channel       string
	component     string
}

func parseUpdateArgs(args []string) (updateCLIOptions, error) {
	opts := updateCLIOptions{component: "mynet"}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "--dry-run":
			opts.dryRun = true
		case "--check":
			opts.checkOnly = true
		case "--silent":
			opts.silent = true
		case "--allow-unsigned":
			opts.allowUnsigned = true
		case "--rollback":
			opts.rollback = true
		case "--channel":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("--channel 缺少参数（stable|beta|dev）")
			}
			i++
			opts.channel = strings.ToLower(strings.TrimSpace(args[i]))
		case "--component":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("--component 缺少参数（agent|mynet|gnb|utc|all）")
			}
			i++
			opts.component = strings.ToLower(strings.TrimSpace(args[i]))
		default:
			if strings.HasPrefix(a, "--channel=") {
				opts.channel = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(a, "--channel=")))
			} else if strings.HasPrefix(a, "--component=") {
				opts.component = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(a, "--component=")))
			} else {
				return opts, fmt.Errorf("未知参数: %s", a)
			}
		}
	}
	if opts.channel != "" && opts.channel != "stable" && opts.channel != "beta" && opts.channel != "dev" {
		return opts, fmt.Errorf("非法 --channel %q（只认 stable|beta|dev）", opts.channel)
	}
	if opts.rollback && len(args) != 1 {
		return opts, fmt.Errorf("--rollback 必须单独使用")
	}
	if opts.component == "agent" {
		opts.component = "mynet"
	}
	switch opts.component {
	case "mynet", "gnb", "utc", "all":
	default:
		return opts, fmt.Errorf("非法 --component %q（只认 agent|mynet|gnb|utc|all）", opts.component)
	}
	return opts, nil
}

// all 优先恢复管理能力。Agent 有更新时提交异步切换，其余组件留到下一次巡检。
func resolveUpdateComponents(spec string) []upgrade.Component {
	switch spec {
	case "utc":
		return []upgrade.Component{upgrade.ComponentUTC}
	case "gnb":
		return []upgrade.Component{upgrade.ComponentGNB}
	case "all":
		return []upgrade.Component{upgrade.ComponentMynet, upgrade.ComponentUTC, upgrade.ComponentGNB}
	default:
		return []upgrade.Component{upgrade.ComponentMynet}
	}
}

// cmdUpdate — 安全静默自更新引擎（支持 mynet / gnb / utc / all）。
//
//	mynet update [--dry-run] [--check] [--silent] [--channel stable|beta|dev]
//	             [--component agent|mynet|gnb|utc|all] [--allow-unsigned]
//
// 安全流程：拉索引 → 渠道/熔断/黑名单/防降级/灰度筛选 → 下载 → 磁盘空间预检 →
// sha256 校验 → Ed25519 离线验签 → 解包 → 写看门狗回滚快照 → 备份 → 原子替换 → 冷探针自检 → 失败回滚。
func cmdUpdate(args []string) int {
	if len(args) == 1 && args[0] == "--status" {
		state := utils.StateDir()
		if _, err := upgrade.LoadPending(state); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		rec := upgrade.LoadStatus(state)
		rec.CurrentVersion = Version
		if err := json.NewEncoder(os.Stdout).Encode(rec); err != nil {
			return 1
		}
		return 0
	}
	opts, err := parseUpdateArgs(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "用法: mynet update --status | --rollback | [--dry-run] [--check] [--silent] [--channel stable|beta|dev] [--component agent|mynet|gnb|utc|all] [--allow-unsigned]\n(%v)\n", err)
		return 2
	}

	stateDir := utils.StateDir()
	confDir := utils.ConfDir()

	if opts.rollback || (!opts.dryRun && !opts.checkOnly) {
		unlock, e := upgrade.LockUpdates(stateDir)
		if e != nil {
			fmt.Fprintln(os.Stderr, "update busy:", e)
			return 1
		}
		defer unlock()
		if !opts.rollback {
			if pending, e := upgrade.LoadPending(stateDir); e != nil {
				fmt.Fprintln(os.Stderr, "update:", e)
				return 1
			} else if pending != nil {
				fmt.Fprintf(os.Stderr, "update: pending %s %s, inspect with mynet update --status\n", pending.Component, pending.ToVersion)
				return 1
			}
		}
	}
	if opts.rollback {
		pending, pErr := upgrade.LoadPending(stateDir)
		if pErr != nil {
			fmt.Fprintf(os.Stderr, "update: 读取待回滚状态失败: %v\n", pErr)
			return 1
		}
		if pending == nil {
			fmt.Println("update: 当前无挂起的升级记录可回滚")
			return 0
		}
		if err := upgrade.RollbackPending(stateDir, "manual rollback via CLI"); err != nil {
			fmt.Fprintf(os.Stderr, "update: 手动回滚失败: %v\n", err)
			return 1
		}
		fmt.Printf("update: 已将 %s 从 %s 回滚至 %s，并拉黑故障版本\n",
			pending.Component, pending.ToVersion, pending.FromVersion)
		return 0
	}

	pol, _ := upgrade.LoadPolicy(confDir)
	channel := pol.Channel
	if opts.channel != "" {
		channel = opts.channel
	}
	if opts.silent && (!pol.Enabled || pol.Mode == "manual") {
		return 0
	}

	index := "https://ctl.mynet.club"
	if v := os.Getenv("MYNET_APPS_INDEX"); v != "" {
		index = v
	}
	comps := resolveUpdateComponents(opts.component)
	products := make([]string, len(comps))
	for i, comp := range comps {
		products[i] = comp.ProductName()
		if comp == upgrade.ComponentMynet {
			products[i], err = upgrade.InstalledAgentProduct()
			if err != nil {
				fmt.Fprintln(os.Stderr, "update: Agent variant:", err)
				return 1
			}
		}
	}
	all, err := upgrade.FetchProducts(index, products)
	if err != nil {
		fmt.Fprintf(os.Stderr, "update: 拉索引失败: %v\n", err)
		return 1
	}

	_, nodeID := utils.ActiveNodeInfo()
	platform := upgrade.HostPlatform()

	requireSig := pol.RequireSignature && !opts.allowUnsigned
	if opts.silent {
		// 静默自动升级一律强制验签，禁止绕过
		requireSig = true
	}

	hasUpdate := false
	statusRec := upgrade.LoadStatus(stateDir)
	if statusRec.Components == nil {
		statusRec.Components = map[string]string{}
	}

	for i, comp := range comps {
		curVer := currentComponentVersion(comp, statusRec.Components)
		product := products[i]
		cand, reason := upgrade.SelectCandidate(all, upgrade.CandidateRequest{
			Component:      comp,
			Product:        product,
			Platform:       platform,
			CurrentVersion: curVer,
			Channel:        channel,
			NodeID:         nodeID,
			PinnedVersion:  pol.PinnedVersion,
			IsBlocked: func(c upgrade.Component, v string) bool {
				return upgrade.IsBlocked(stateDir, c, v)
			},
		})
		if cand == nil {
			if !opts.silent {
				if opts.component == "mynet" && reason == "已是最新" {
					fmt.Printf("up to date: %s\n", curVer)
				} else {
					fmt.Printf("%s: %s（当前 %s）\n", comp, reason, curVer)
				}
			}
			continue
		}

		hasUpdate = true
		if opts.checkOnly {
			fmt.Printf("update available: %s %s -> %s\n", comp, curVer, cand.Version)
			continue
		}
		if opts.dryRun {
			cmp := upgrade.CompareVersions(cand.Version, curVer)
			printUpdatePlan(curVer, *cand, cmp)
			continue
		}

		if !opts.silent {
			fmt.Printf("upgrading %s %s -> %s (%s)\n", comp, curVer, cand.Version, cand.Platform)
		}
		installOpts := upgrade.InstallOptions{
			RequireSignature: requireSig,
			ManagedAgent:     comp == upgrade.ComponentMynet,
			FromVersion:      curVer,
		}
		if installOpts.ManagedAgent {
			installOpts.StateDir = stateDir
		}
		if err := upgrade.InstallWith(*cand, installOpts); err != nil {
			fmt.Fprintf(os.Stderr, "update (%s): %v\n", comp, err)
			return 1
		}
		if installOpts.ManagedAgent {
			statusRec.LastResult = "agent_queued"
			statusRec.LastError = ""
			statusRec.AvailableVersion = cand.Version
			statusRec.LastCheckAt = time.Now().Unix()
			_ = upgrade.SaveStatus(stateDir, statusRec)
			fmt.Printf("agent switch queued: %s (remaining components deferred)\n", cand.Version)
			return 0
		}
		statusRec.Components[string(comp)] = cand.Version
		statusRec.LastCheckAt = time.Now().Unix()
		statusRec.LastResult = "installed"
		statusRec.LastError = ""
		_ = upgrade.SaveStatus(stateDir, statusRec)
		if !opts.silent {
			fmt.Printf("upgraded %s -> %s\n", comp, cand.Version)
		}
	}

	if opts.checkOnly {
		if hasUpdate {
			return 10
		}
		return 0
	}
	return 0
}

func currentComponentVersion(comp upgrade.Component, recorded map[string]string) string {
	if comp == upgrade.ComponentMynet {
		return Version
	}
	if v := strings.TrimSpace(recorded[string(comp)]); v != "" {
		return v
	}
	return "0.0.0"
}

// pickLatestMynet 按语义版本取最新的 mynet 组件。
// 版本比较必须按语义而非字典序：字典序下 "0.10.0" < "0.9.0"，
// 会把更旧的版本当成「最新」——症状是升级后版本号变小，且不报错。
func pickLatestMynet(all []upgrade.Artifact) *upgrade.Artifact {
	// G4-C / CPI-76：必须用 HostPlatform（OpenWrt=linux+/etc/openwrt_release），
	// 不能只看 runtime.GOOS —— 否则 OpenWrt 上恒选 linux 裸包路径。
	return pickLatestMynetForPlatform(all, upgrade.HostPlatform())
}

// pickLatestMynetForPlatform 自更新只取 **archive**（zip/tgz），
// 不取 installer（exe/dmg/pkg/ipk 是装机件，不能拿来原地替换）。
// platform 形如 "windows/amd64"、"openwrt/mipsel"。
func pickLatestMynetForPlatform(all []upgrade.Artifact, platform string) *upgrade.Artifact {
	var best *upgrade.Artifact
	for i := range all {
		a := &all[i]
		if a.Component != upgrade.ComponentMynet || a.Platform != platform {
			continue
		}
		// 显式 kind 优先；无 kind 时按扩展名判断；Ext/Kind 皆空 = 旧索引，视为可自更新
		if a.Kind == "archive" || (a.Kind == "" && (a.IsArchive() || (a.Ext == "" && !a.IsInstaller()))) {
			if best == nil || upgrade.CompareVersions(a.Version, best.Version) > 0 {
				best = a
			}
		}
	}
	return best
}

// printUpdatePlan — U4 dry-run：把「校验和 + 签名 + 回滚」计划摊开，不执行。
func printUpdatePlan(cur string, a upgrade.Artifact, cmp int) {
	fmt.Println("update plan（--dry-run，未下载未替换）")
	fmt.Printf("  组件:     %s\n", a.Component)
	fmt.Printf("  当前版本: %s\n", cur)
	fmt.Printf("  目标版本: %s  (%s, channel=%s)\n", a.Version, a.Platform, a.Channel)
	switch {
	case cmp > 0:
		fmt.Println("  动作:     升级")
	case cmp == 0:
		fmt.Println("  动作:     无（版本相同）")
	default:
		fmt.Println("  动作:     无（索引版本更旧，拒绝降级）")
	}
	fmt.Printf("  产物 URL: %s\n", a.URL)
	if a.Checksum != "" {
		fmt.Printf("  校验和:   sha256 %s\n", normalizeSum(a.Checksum))
		fmt.Println("  校验步骤: 下载 → 磁盘空间预检 → sha256 校验 → Ed25519 离线验签；不符即拒")
	} else {
		fmt.Println("  校验和:   缺失 —— Install 会拒绝安装（完整性保护不降级）")
	}
	if a.Signature != "" {
		fmt.Println("  签名状态: 已附带 Ed25519 离线签名")
	} else {
		fmt.Println("  签名状态: 缺失 —— 默认强制验签将拒绝安装")
	}
	fmt.Println("  安装步骤: 解包 → 写 upgrade_pending.json 看门狗快照 → 备份 *.bak → 原子替换 → 冷探针自检")
	fmt.Println("  回滚步骤: 自检或重启看门狗失败 → 自动还原原二进制并拉黑故障版本")
}

func normalizeSum(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func cmdReleaseSign(args []string) int {
	return upgrade.RunSignCLI(args)
}
