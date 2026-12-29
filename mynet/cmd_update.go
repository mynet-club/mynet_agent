package mynet

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/upgrade"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

type updateCLIOptions struct {
	plan          bool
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
	explicitComponent := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "--plan":
			opts.plan = true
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
			explicitComponent = true
			if i+1 >= len(args) {
				return opts, fmt.Errorf("--component 缺少参数（agent|mynet|gnb|utc|tray|tips_kb|all|align）")
			}
			i++
			opts.component = strings.ToLower(strings.TrimSpace(args[i]))
		default:
			if strings.HasPrefix(a, "--channel=") {
				opts.channel = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(a, "--channel=")))
			} else if strings.HasPrefix(a, "--component=") {
				explicitComponent = true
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
	if opts.plan {
		if opts.rollback || opts.allowUnsigned || opts.silent || opts.dryRun || opts.checkOnly {
			return opts, fmt.Errorf("--plan 只接受 --channel 和 --component")
		}
		if !explicitComponent || opts.component == "all" {
			opts.component = ""
			return opts, nil
		}
		if product, ok := map[string]string{"mynet": "mynet-agent", "utc": "utc-client", "tray": "mynet-tray"}[opts.component]; ok {
			opts.component = product
		}
		if !upgrade.LogicalPackagesV2[opts.component] {
			return opts, fmt.Errorf("非法 --plan --component %q", opts.component)
		}
		return opts, nil
	}
	switch opts.component {
	case "mynet", "gnb", "utc", "tray", "tips_kb", "all", "align":
	default:
		return opts, fmt.Errorf("非法 --component %q（只认 agent|mynet|gnb|utc|tray|tips_kb|all|align）", opts.component)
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
	case "tray":
		return []upgrade.Component{upgrade.ComponentTray}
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
	if code, handled := tryUpdateV2(args); handled {
		return code
	}
	if len(args) > 0 && args[0] == "--guarded" {
		if runtime.GOOS != "linux" {
			return 2
		}
		evidence, err := guardedUpdate(args[1:])
		if err != nil {
			fmt.Fprintln(os.Stderr, "原位升级检查未通过")
			return 1
		}
		if json.NewEncoder(os.Stdout).Encode(evidence) != nil {
			return 1
		}
		return 0
	}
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
		fmt.Fprintf(os.Stderr, "用法: mynet update --plan | --status | --rollback | [--dry-run] [--check] [--silent] [--channel stable|beta|dev] [--component agent|mynet|gnb|utc|all] [--allow-unsigned]\n(%v)\n", err)
		return 2
	}

	if opts.plan {
		plan, err := BuildUpgradePlanV2(upgrade.PlanRequestV2{Channel: opts.channel, Package: opts.component})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if err = json.NewEncoder(os.Stdout).Encode(plan); err != nil {
			return 1
		}
		return 0
	}

	stateDir := utils.StateDir()
	confDir := utils.ConfDir()

	if opts.rollback || (!opts.dryRun && !opts.checkOnly) {
		generation, err := upgrade.LoadGenerationV2(upgrade.InstallRootV2())
		if err != nil || generation.ID != "" {
			if opts.silent && err == nil {
				return 0
			}
			fmt.Fprintln(os.Stderr, "托管安装请先使用 mynet update --plan，再执行确认后的计划")
			return 1
		}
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
	_, nodeID := utils.ActiveNodeInfo()
	platform := upgrade.HostPlatform()

	requireSig := pol.RequireSignature && !opts.allowUnsigned
	if opts.silent {
		// 静默自动升级一律强制验签，禁止绕过
		requireSig = true
	}

	if opts.component == "tips_kb" {
		return runTipsKBUpdate(opts, stateDir, index)
	}
	if opts.component == "align" {
		return runAlignSubtools(opts, stateDir, index, channel, nodeID, platform, pol.PinnedVersion, requireSig)
	}

	comps := resolveUpdateComponents(opts.component)
	products := make([]string, len(comps))
	agentProduct := ""
	for i, comp := range comps {
		products[i] = comp.ProductName()
		if comp == upgrade.ComponentMynet {
			products[i], err = upgrade.InstalledAgentProduct()
			if err != nil {
				fmt.Fprintln(os.Stderr, "update: Agent variant:", err)
				return 1
			}
			agentProduct = products[i]
		}
	}
	all, prodErrs, err := upgrade.FetchProductsPartial(index, products)
	if err != nil {
		fmt.Fprintf(os.Stderr, "update: 拉索引失败: %v\n", err)
		return 1
	}

	hasUpdate := false
	var sourceErrs []string
	statusRec := upgrade.LoadStatus(stateDir)
	statusRec.CurrentVersion = Version
	if agentProduct != "" {
		statusRec.AgentProduct = agentProduct
	}
	if statusRec.Components == nil {
		statusRec.Components = map[string]string{}
	}
	if statusRec.ComponentStates == nil {
		statusRec.ComponentStates = map[string]upgrade.ComponentStatus{}
	}

	openWrtSeries := upgrade.HostOpenWrtSeries()

	for i, comp := range comps {
		product := products[i]
		curVer, installed := detectInstalledComponentVersion(comp, statusRec.Components)

		// 非 Agent 组件在 --component all 巡检中若本机未安装，标记 not_installed 并跳过，
		// 避免把未安装组件误判为 0.0.0 触发误装或被其远端源异常阻塞。
		if !installed && opts.component == "all" {
			statusRec.ComponentStates[string(comp)] = upgrade.ComponentStatus{
				Component: string(comp),
				Product:   product,
				State:     "not_installed",
				Message:   "本机未安装该组件",
			}
			if !opts.silent {
				fmt.Printf("%s: 未安装（跳过）\n", comp)
			}
			continue
		}

		if pErr := prodErrs[product]; pErr != nil {
			errMsg := fmt.Sprintf("%s: %v", product, pErr)
			statusRec.ComponentStates[string(comp)] = upgrade.ComponentStatus{
				Component:      string(comp),
				Product:        product,
				State:          "source_error",
				CurrentVersion: curVer,
				Message:        "升级源异常",
				Error:          pErr.Error(),
			}
			sourceErrs = append(sourceErrs, errMsg)
			if opts.component != "all" {
				statusRec.LastCheckAt = time.Now().Unix()
				statusRec.LastResult = "source_error"
				statusRec.LastError = errMsg
				_ = upgrade.SaveStatus(stateDir, statusRec)
				fmt.Fprintf(os.Stderr, "update: 升级源异常 (%s): %v\n", comp, pErr)
				return 1
			}
			fmt.Fprintf(os.Stderr, "update: 升级源异常（已隔离，不影响其他组件）%s: %v\n", comp, pErr)
			continue
		}

		forceReinstall := false
		var missingSuite []string
		if comp == upgrade.ComponentGNB {
			complete, missing := gnbSuiteStatusOnHost()
			if !installed || !complete {
				forceReinstall = true
				missingSuite = missing
				if !installed {
					curVer = "0.0.0"
				}
			}
		}
		if curVer == "" {
			curVer = "0.0.0"
		}
		cand, reason := upgrade.SelectCandidate(all, upgrade.CandidateRequest{
			Component:      comp,
			Product:        product,
			Platform:       platform,
			OpenWrtSeries:  openWrtSeries,
			CurrentVersion: curVer,
			ForceReinstall: forceReinstall,
			Channel:        channel,
			NodeID:         nodeID,
			PinnedVersion:  pol.PinnedVersion,
			IsBlocked: func(c upgrade.Component, v string) bool {
				return upgrade.IsBlocked(stateDir, c, v)
			},
		})
		if cand == nil {
			state := "up_to_date"
			switch {
			case reason == "当前渠道无可用产物":
				state = "no_channel_artifact"
			case strings.Contains(reason, "拉黑") || strings.Contains(reason, "熔断") || strings.Contains(reason, "锁定"):
				state = "blocked"
			}
			statusRec.ComponentStates[string(comp)] = upgrade.ComponentStatus{
				Component:      string(comp),
				Product:        product,
				State:          state,
				CurrentVersion: curVer,
				Message:        reason,
			}
			if !opts.silent {
				if opts.component == "mynet" && reason == "已是最新" {
					fmt.Printf("Agent up to date: %s\n", curVer)
				} else {
					fmt.Printf("%s: %s（当前 %s）\n", comp, reason, curVer)
				}
			}
			continue
		}

		hasUpdate = true
		availMsg := fmt.Sprintf("发现新版本 %s", cand.Version)
		if !installed {
			availMsg = fmt.Sprintf("未安装，可安装 %s", cand.Version)
		} else if len(missingSuite) > 0 {
			availMsg = fmt.Sprintf("套件缺件(%s)，需补齐至 %s", strings.Join(missingSuite, "/"), cand.Version)
		}
		statusRec.ComponentStates[string(comp)] = upgrade.ComponentStatus{
			Component:        string(comp),
			Product:          product,
			State:            "update_available",
			CurrentVersion:   curVer,
			AvailableVersion: cand.Version,
			Message:          availMsg,
		}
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
			statusRec.ComponentStates[string(comp)] = upgrade.ComponentStatus{
				Component:        string(comp),
				Product:          product,
				State:            "upgrade_failed",
				CurrentVersion:   curVer,
				AvailableVersion: cand.Version,
				Message:          "升级失败",
				Error:            err.Error(),
			}
			statusRec.LastCheckAt = time.Now().Unix()
			statusRec.LastResult = "upgrade_failed"
			statusRec.LastError = err.Error()
			_ = upgrade.SaveStatus(stateDir, statusRec)
			fmt.Fprintf(os.Stderr, "update (%s): %v\n", comp, err)
			return 1
		}
		if installOpts.ManagedAgent {
			statusRec.ComponentStates[string(comp)] = upgrade.ComponentStatus{
				Component:        string(comp),
				Product:          product,
				State:            "agent_queued",
				CurrentVersion:   curVer,
				AvailableVersion: cand.Version,
				Message:          "已提交异步切换",
			}
			statusRec.LastResult = "agent_queued"
			statusRec.LastError = ""
			statusRec.AvailableVersion = cand.Version
			statusRec.LastCheckAt = time.Now().Unix()
			_ = upgrade.SaveStatus(stateDir, statusRec)
			fmt.Printf("agent switch queued: %s (remaining components deferred)\n", cand.Version)
			return 0
		}
		statusRec.Components[string(comp)] = cand.Version
		statusRec.ComponentStates[string(comp)] = upgrade.ComponentStatus{
			Component:      string(comp),
			Product:        product,
			State:          "installed",
			CurrentVersion: cand.Version,
			Message:        fmt.Sprintf("已升级至 %s", cand.Version),
		}
		statusRec.LastCheckAt = time.Now().Unix()
		statusRec.LastResult = "installed"
		statusRec.LastError = ""
		_ = upgrade.SaveStatus(stateDir, statusRec)
		if !opts.silent {
			fmt.Printf("upgraded %s -> %s\n", comp, cand.Version)
		}
	}

	statusRec.LastCheckAt = time.Now().Unix()
	if len(sourceErrs) > 0 {
		statusRec.LastError = strings.Join(sourceErrs, "; ")
	}
	_ = upgrade.SaveStatus(stateDir, statusRec)

	if opts.checkOnly {
		if hasUpdate {
			return 10
		}
		if len(sourceErrs) > 0 {
			return 1
		}
		return 0
	}
	if len(sourceErrs) > 0 && !hasUpdate {
		return 1
	}
	return 0
}

func runTipsKBUpdate(opts updateCLIOptions, stateDir, index string) int {
	statusRec := upgrade.LoadStatus(stateDir)
	statusRec.CurrentVersion = Version
	if statusRec.Components == nil {
		statusRec.Components = map[string]string{}
	}
	if statusRec.ComponentStates == nil {
		statusRec.ComponentStates = map[string]upgrade.ComponentStatus{}
	}
	manifest, _ := upgrade.LoadInstalledReleaseManifest(utils.PrefixDir(), upgrade.TrustedReleasePublicKeys)
	if opts.checkOnly || opts.dryRun {
		align := upgrade.VerifyManifestAlignment(manifest, upgrade.AlignmentOptions{
			PrefixDir:    utils.PrefixDir(),
			ConfLocalDir: utils.LocalConfDir(),
			AgentVersion: Version,
		})
		for _, c := range align.Components {
			if c.Name != "tips_kb" {
				continue
			}
			if c.Aligned {
				statusRec.ComponentStates["tips_kb"] = upgrade.ComponentStatus{
					Component:      "tips_kb",
					Product:        "tips_kb",
					State:          "up_to_date",
					CurrentVersion: c.ActualVersion,
					Message:        "知识库已对齐",
				}
				statusRec.LastCheckAt = time.Now().Unix()
				_ = upgrade.SaveStatus(stateDir, statusRec)
				if !opts.silent {
					fmt.Printf("tips_kb: 已对齐（当前 %s）\n", c.ActualVersion)
				}
				return 0
			}
			statusRec.ComponentStates["tips_kb"] = upgrade.ComponentStatus{
				Component:        "tips_kb",
				Product:          "tips_kb",
				State:            "update_available",
				CurrentVersion:   c.ActualVersion,
				AvailableVersion: c.ExpectedVersion,
				Message:          c.Reason,
			}
			statusRec.LastCheckAt = time.Now().Unix()
			_ = upgrade.SaveStatus(stateDir, statusRec)
			fmt.Printf("update available: tips_kb %s -> %s\n", c.ActualVersion, c.ExpectedVersion)
			if opts.checkOnly {
				return 10
			}
			return 0
		}
		return 0
	}

	ver, err := upgrade.AlignTipsKB(manifest, utils.PrefixDir(), utils.LocalConfDir(), index, nil)
	if err != nil {
		statusRec.ComponentStates["tips_kb"] = upgrade.ComponentStatus{
			Component: "tips_kb",
			Product:   "tips_kb",
			State:     "upgrade_failed",
			Message:   "知识库更新失败",
			Error:     err.Error(),
		}
		statusRec.LastCheckAt = time.Now().Unix()
		statusRec.LastResult = "upgrade_failed"
		statusRec.LastError = err.Error()
		_ = upgrade.SaveStatus(stateDir, statusRec)
		fmt.Fprintf(os.Stderr, "update (tips_kb): %v\n", err)
		return 1
	}
	statusRec.Components["tips_kb"] = ver
	statusRec.ComponentStates["tips_kb"] = upgrade.ComponentStatus{
		Component:      "tips_kb",
		Product:        "tips_kb",
		State:          "installed",
		CurrentVersion: ver,
		Message:        fmt.Sprintf("已更新至 %s", ver),
	}
	statusRec.LastCheckAt = time.Now().Unix()
	statusRec.LastResult = "installed"
	statusRec.LastError = ""
	_ = upgrade.SaveStatus(stateDir, statusRec)
	if !opts.silent {
		fmt.Printf("upgraded tips_kb -> %s\n", ver)
	}
	return 0
}

type alignSubtoolSpec struct {
	comp          upgrade.Component
	product       string
	targetVersion string
	forceInstall  bool
}

// runAlignSubtools 按主应用清单（Desktop/Lite/CLI 的 release-manifest.json 或 OpenWrt 的 openwrt-bundle.json）
// 拉齐本机各子工具版本（gnb 四件套安装/补齐、utc、tray、tips_kb），使子工具与主应用版本保持一致。
func runAlignSubtools(opts updateCLIOptions, stateDir, index, channel, nodeID, platform, pinned string, requireSig bool) int {
	statusRec := upgrade.LoadStatus(stateDir)
	statusRec.CurrentVersion = Version
	if statusRec.Components == nil {
		statusRec.Components = map[string]string{}
	}
	if statusRec.ComponentStates == nil {
		statusRec.ComponentStates = map[string]upgrade.ComponentStatus{}
	}

	var specs []alignSubtoolSpec
	hasUpdate := false
	var sourceErrs []string
	openWrtSeries := upgrade.HostOpenWrtSeries()
	isOpenWrt := upgrade.IsOpenWrtHost()

	var manifest *upgrade.ReleaseManifest
	if isOpenWrt {
		bundle, _ := upgrade.LoadOpenWrtBundleManifest()
		gnbTarget := ""
		if bundle != nil {
			gnbTarget = strings.TrimSpace(bundle.GNBVersion)
		}
		specs = append(specs, alignSubtoolSpec{
			comp:          upgrade.ComponentGNB,
			product:       upgrade.ComponentGNB.ProductName(),
			targetVersion: gnbTarget,
			forceInstall:  true,
		})
		if _, utcInstalled := detectInstalledComponentVersion(upgrade.ComponentUTC, statusRec.Components); utcInstalled {
			specs = append(specs, alignSubtoolSpec{
				comp:    upgrade.ComponentUTC,
				product: upgrade.ComponentUTC.ProductName(),
			})
		}
	} else {
		manifest, _ = upgrade.LoadInstalledReleaseManifest(utils.PrefixDir(), upgrade.TrustedReleasePublicKeys)
		platKey := upgrade.DefaultPlatformKey()
		agentProd, _ := upgrade.InstalledAgentProduct()

		// 1. 先检查/拉齐 tips_kb
		if manifest != nil {
			align := upgrade.VerifyManifestAlignment(manifest, upgrade.AlignmentOptions{
				PrefixDir:    utils.PrefixDir(),
				ConfLocalDir: utils.LocalConfDir(),
				AgentProduct: agentProd,
				AgentVersion: Version,
			})
			for _, c := range align.Components {
				if c.Name != "tips_kb" {
					continue
				}
				if c.Aligned {
					statusRec.ComponentStates["tips_kb"] = upgrade.ComponentStatus{
						Component:      "tips_kb",
						Product:        "tips_kb",
						State:          "up_to_date",
						CurrentVersion: c.ActualVersion,
						Message:        "已对齐主应用清单",
					}
					break
				}
				hasUpdate = true
				if opts.checkOnly || opts.dryRun {
					statusRec.ComponentStates["tips_kb"] = upgrade.ComponentStatus{
						Component:        "tips_kb",
						Product:          "tips_kb",
						State:            "update_available",
						CurrentVersion:   c.ActualVersion,
						AvailableVersion: c.ExpectedVersion,
						Message:          c.Reason,
					}
					fmt.Printf("update available: tips_kb %s -> %s\n", c.ActualVersion, c.ExpectedVersion)
				} else {
					ver, err := upgrade.AlignTipsKB(manifest, utils.PrefixDir(), utils.LocalConfDir(), index, nil)
					if err != nil {
						sourceErrs = append(sourceErrs, "tips_kb: "+err.Error())
						statusRec.ComponentStates["tips_kb"] = upgrade.ComponentStatus{
							Component: "tips_kb",
							Product:   "tips_kb",
							State:     "upgrade_failed",
							Message:   "知识库更新失败",
							Error:     err.Error(),
						}
					} else {
						statusRec.Components["tips_kb"] = ver
						statusRec.ComponentStates["tips_kb"] = upgrade.ComponentStatus{
							Component:      "tips_kb",
							Product:        "tips_kb",
							State:          "installed",
							CurrentVersion: ver,
							Message:        fmt.Sprintf("已更新至 %s", ver),
						}
					}
				}
				break
			}
		}

		// 2. 确定需要拉齐的二进制子工具（gnb / utc / tray）
		gnbTarget := ""
		utcTarget := ""
		trayTarget := ""
		if manifest != nil {
			gnbTarget = strings.TrimSpace(manifest.Components.GNB.Version)
			if _, ok := manifest.Components.UTC.Platforms[platKey]; ok {
				utcTarget = strings.TrimSpace(manifest.Components.UTC.Version)
			}
			if agentProd == "mynet-lite" {
				if _, ok := manifest.Components.Tray.LitePlatforms[platKey]; ok {
					trayTarget = strings.TrimSpace(manifest.Components.Tray.Version)
				}
			}
		}
		specs = append(specs, alignSubtoolSpec{
			comp:          upgrade.ComponentGNB,
			product:       upgrade.ComponentGNB.ProductName(),
			targetVersion: gnbTarget,
			forceInstall:  true,
		})
		if utcTarget != "" {
			specs = append(specs, alignSubtoolSpec{
				comp:          upgrade.ComponentUTC,
				product:       upgrade.ComponentUTC.ProductName(),
				targetVersion: utcTarget,
				forceInstall:  true,
			})
		} else if _, utcInstalled := detectInstalledComponentVersion(upgrade.ComponentUTC, statusRec.Components); utcInstalled {
			specs = append(specs, alignSubtoolSpec{
				comp:    upgrade.ComponentUTC,
				product: upgrade.ComponentUTC.ProductName(),
			})
		}
		if trayTarget != "" {
			specs = append(specs, alignSubtoolSpec{
				comp:          upgrade.ComponentTray,
				product:       upgrade.ComponentTray.ProductName(),
				targetVersion: trayTarget,
				forceInstall:  true,
			})
		}
	}

	products := make([]string, 0, len(specs))
	for _, sp := range specs {
		products = append(products, sp.product)
	}
	var all []upgrade.Artifact
	var prodErrs map[string]error
	if len(products) > 0 {
		var err error
		all, prodErrs, err = upgrade.FetchProductsPartial(index, products)
		if err != nil {
			fmt.Fprintf(os.Stderr, "update: 拉索引失败: %v\n", err)
			return 1
		}
	}

	for _, sp := range specs {
		curVer, installed := detectInstalledComponentVersion(sp.comp, statusRec.Components)
		if pErr := prodErrs[sp.product]; pErr != nil {
			errMsg := fmt.Sprintf("%s: %v", sp.product, pErr)
			statusRec.ComponentStates[string(sp.comp)] = upgrade.ComponentStatus{
				Component:      string(sp.comp),
				Product:        sp.product,
				State:          "source_error",
				CurrentVersion: curVer,
				Message:        "升级源异常",
				Error:          pErr.Error(),
			}
			sourceErrs = append(sourceErrs, errMsg)
			continue
		}

		needReinstall := false
		var missingSuite []string
		if sp.comp == upgrade.ComponentGNB {
			complete, missing := gnbSuiteStatusOnHost()
			if !installed || !complete {
				needReinstall = true
				missingSuite = missing
			}
		} else if !installed && sp.forceInstall {
			needReinstall = true
		}

		// 若已安装、四件套完整，且版本已与主应用清单锁定目标一致，则跳过
		if installed && !needReinstall && sp.targetVersion != "" && sameAlignVersion(curVer, sp.targetVersion) {
			statusRec.ComponentStates[string(sp.comp)] = upgrade.ComponentStatus{
				Component:      string(sp.comp),
				Product:        sp.product,
				State:          "up_to_date",
				CurrentVersion: curVer,
				Message:        "已对齐主应用清单",
			}
			continue
		}
		if curVer == "" {
			curVer = "0.0.0"
		}
		cand, reason := upgrade.SelectCandidate(all, upgrade.CandidateRequest{
			Component:      sp.comp,
			Product:        sp.product,
			Platform:       platform,
			OpenWrtSeries:  openWrtSeries,
			CurrentVersion: curVer,
			TargetVersion:  sp.targetVersion,
			ForceReinstall: needReinstall || sp.targetVersion != "",
			Channel:        channel,
			NodeID:         nodeID,
			PinnedVersion:  pinned,
			IsBlocked: func(c upgrade.Component, v string) bool {
				return upgrade.IsBlocked(stateDir, c, v)
			},
		})
		if cand == nil {
			state := "up_to_date"
			if reason == "当前渠道无可用产物" || strings.Contains(reason, "未找到匹配目标版本") {
				state = "no_channel_artifact"
			}
			statusRec.ComponentStates[string(sp.comp)] = upgrade.ComponentStatus{
				Component:      string(sp.comp),
				Product:        sp.product,
				State:          state,
				CurrentVersion: curVer,
				Message:        reason,
			}
			continue
		}

		hasUpdate = true
		availMsg := fmt.Sprintf("可更新至 %s", cand.Version)
		if !installed {
			availMsg = fmt.Sprintf("未安装，将安装 %s", cand.Version)
		} else if len(missingSuite) > 0 {
			availMsg = fmt.Sprintf("套件缺件(%s)，将补齐至 %s", strings.Join(missingSuite, "/"), cand.Version)
		}
		statusRec.ComponentStates[string(sp.comp)] = upgrade.ComponentStatus{
			Component:        string(sp.comp),
			Product:          sp.product,
			State:            "update_available",
			CurrentVersion:   curVer,
			AvailableVersion: cand.Version,
			Message:          availMsg,
		}
		if opts.checkOnly {
			fmt.Printf("update available: %s %s -> %s\n", sp.comp, curVer, cand.Version)
			continue
		}
		if opts.dryRun {
			printUpdatePlan(curVer, *cand, upgrade.CompareVersions(cand.Version, curVer))
			continue
		}
		if err := upgrade.InstallWith(*cand, upgrade.InstallOptions{
			RequireSignature: requireSig,
			FromVersion:      curVer,
		}); err != nil {
			statusRec.ComponentStates[string(sp.comp)] = upgrade.ComponentStatus{
				Component:        string(sp.comp),
				Product:          sp.product,
				State:            "upgrade_failed",
				CurrentVersion:   curVer,
				AvailableVersion: cand.Version,
				Message:          "更新失败",
				Error:            err.Error(),
			}
			sourceErrs = append(sourceErrs, fmt.Sprintf("%s: %v", sp.comp, err))
			continue
		}
		statusRec.Components[string(sp.comp)] = cand.Version
		statusRec.ComponentStates[string(sp.comp)] = upgrade.ComponentStatus{
			Component:      string(sp.comp),
			Product:        sp.product,
			State:          "installed",
			CurrentVersion: cand.Version,
			Message:        fmt.Sprintf("已更新至 %s", cand.Version),
		}
		if !opts.silent {
			fmt.Printf("aligned %s -> %s\n", sp.comp, cand.Version)
		}
	}

	statusRec.LastCheckAt = time.Now().Unix()
	if len(sourceErrs) > 0 {
		statusRec.LastError = strings.Join(sourceErrs, "; ")
	} else {
		statusRec.LastError = ""
		if !opts.checkOnly && !opts.dryRun && hasUpdate {
			statusRec.LastResult = "installed"
		}
	}
	_ = upgrade.SaveStatus(stateDir, statusRec)

	if opts.checkOnly {
		if hasUpdate {
			return 10
		}
		if len(sourceErrs) > 0 {
			return 1
		}
		return 0
	}
	if len(sourceErrs) > 0 && !hasUpdate {
		return 1
	}
	return 0
}

func sameAlignVersion(cur, target string) bool {
	c := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(cur)), "v")
	t := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(target)), "v")
	if c == "" || t == "" {
		return false
	}
	return c == t || strings.HasPrefix(c, t+"-")
}

func gnbSuiteStatusOnHost() (bool, []string) {
	binName := "gnb"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	if p := findInstalledBinary(binName); p != "" {
		return upgrade.GNBSuiteStatus(filepath.Dir(p))
	}
	return upgrade.GNBSuiteStatus(upgrade.DefaultGNBBinDir())
}

func currentComponentVersion(comp upgrade.Component, recorded map[string]string) string {
	v, _ := detectInstalledComponentVersion(comp, recorded)
	if v == "" {
		return "0.0.0"
	}
	return v
}

var semverExtractRe = regexp.MustCompile(`v?(\d+\.\d+\.\d+(?:[.-][0-9A-Za-z.-]+)?)`)

// detectInstalledComponentVersion 探测本机已安装组件及其真实版本号，避免把未安装或内置组件误报为 0.0.0。
func detectInstalledComponentVersion(comp upgrade.Component, recorded map[string]string) (string, bool) {
	if comp == upgrade.ComponentMynet {
		return Version, true
	}
	binName := ""
	switch comp {
	case upgrade.ComponentGNB:
		binName = "gnb"
	case upgrade.ComponentUTC:
		binName = "utcd"
	case upgrade.ComponentTray:
		binName = "mynet_tray"
	default:
		if v := strings.TrimSpace(recorded[string(comp)]); v != "" {
			return v, true
		}
		return "", false
	}
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := findInstalledBinary(binName)
	if binPath == "" {
		return "", false
	}
	if v := strings.TrimSpace(recorded[string(comp)]); v != "" {
		return v, true
	}
	if probed := probeBinaryVersion(binPath); probed != "" {
		return probed, true
	}
	return "0.0.0", true
}

func findInstalledBinary(name string) string {
	candidates := []string{}
	if name == "gnb" || name == "gnb.exe" {
		candidates = append(candidates, filepath.Join(upgrade.DefaultGNBBinDir(), name))
	}
	if exe, err := os.Executable(); err == nil {
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), name))
	}
	candidates = append(candidates, filepath.Join(utils.PrefixBinDir(), name))
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func probeBinaryVersion(binPath string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, binPath, "--version").CombinedOutput()
	if err != nil && len(out) == 0 {
		return ""
	}
	if m := semverExtractRe.FindStringSubmatch(string(out)); len(m) == 2 {
		return "v" + m[1]
	}
	return ""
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
