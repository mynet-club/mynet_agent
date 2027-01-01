package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/upgrade" // GUARD-OK 组合根：注入自升级策略与 Pending-Commit 观察窗
	"github.com/mynet-club/mynet_agent/mynetd/localapi"
	"github.com/mynet-club/mynet_agent/shared/logger"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

const (
	// upgradeCommitGrace 启动后稳定运行满 15s 才提交 pending 升级，防止秒崩误提交。
	upgradeCommitGrace = 15 * time.Second
)

// upgradeManager 托管 mynetd 的启动看门狗确认、后台静默巡检与 Local API 状态。
// 遵循 B2 架构边界：mynetd 只做调度与看门狗，实际下载/验签/替换全部通过 ops 委托给 mynet 执行器。
type upgradeManager struct {
	mu           sync.Mutex
	confDir      string
	stateDir     string
	binDir       string
	prefixDir    string
	v2Root       string
	ops          func(argv []string) (any, error)
	tryExclusive func(fn func() error) bool
	commitGrace  time.Duration
	clientHello  *upgrade.ClientHello
}

func newUpgradeManager(ops func(argv []string) (any, error), tryExclusive func(fn func() error) bool) *upgradeManager {
	binDir := utils.PrefixBinDir()
	if exe, err := os.Executable(); err == nil {
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		binDir = filepath.Dir(exe)
	}
	return &upgradeManager{
		confDir:      utils.ConfDir(),
		stateDir:     utils.StateDir(),
		binDir:       binDir,
		prefixDir:    utils.PrefixDir(),
		ops:          ops,
		tryExclusive: tryExclusive,
		commitGrace:  upgradeCommitGrace,
	}
}

// RecordClientHello 接收 Desktop Tauri 壳（或 Lite 托盘）上报的真实版本与二进制指纹，并立即返回最新对齐状态。
func (m *upgradeManager) RecordClientHello(req localapi.UpgradeClientHelloRequest) (localapi.UpgradeStatusResponse, error) {
	ct := strings.ToLower(strings.TrimSpace(req.ClientType))
	switch ct {
	case "desktop", "lite", "cli", "browser":
	default:
		return localapi.UpgradeStatusResponse{}, fmt.Errorf("invalid client_type %q (want desktop|lite|cli|browser)", req.ClientType)
	}
	m.mu.Lock()
	m.clientHello = &upgrade.ClientHello{
		ClientType:       ct,
		DesktopVersion:   strings.TrimSpace(req.DesktopVersion),
		DesktopExePath:   strings.TrimSpace(req.DesktopExePath),
		DesktopExeSHA256: strings.ToLower(strings.TrimSpace(req.DesktopExeSHA256)),
		TrayBundled:      req.TrayBundled,
		ReportedAt:       time.Now().Unix(),
	}
	m.mu.Unlock()
	return m.Status(), nil
}

// StartupWatchdog 在 mynetd 启动最早期调用：
//  1. 清理 Windows 上次改名替换遗留的 *.old 文件；
//  2. 检查 upgrade_pending.json：若重启次数超限或超过 90s 未提交，自动回滚旧版并拉黑故障版本。
//
// 返回 rolledBack=true 表示已恢复旧版二进制，调用方应尽快退出让服务管理器拉起回滚后的旧版。
func (m *upgradeManager) StartupWatchdog() (rolledBack bool, reason string) {
	upgrade.CleanupStaleOldBinaries(m.binDir)
	rb, why, err := upgrade.RecordBootAttempt(m.stateDir, time.Now())
	if err != nil {
		logger.Warn("升级看门狗启动检查失败", "err", err)
		return false, ""
	}
	if rb {
		logger.Error("升级看门狗触发自动回滚，已恢复旧版二进制并拉黑故障版本", "reason", why)
		_ = upgrade.SaveStatus(m.stateDir, upgrade.StatusRecord{
			LastCheckAt:    time.Now().Unix(),
			LastResult:     "rolled_back",
			LastError:      why,
			CurrentVersion: utils.AppVersion,
		})
		return true, why
	}
	return false, ""
}

// Run 启动两项后台任务：
//  1. 稳定运行满 commitGrace（15s）后提交挂起的 upgrade_pending.json；
//  2. 按策略周期（默认 6h + 随机抖动）静默巡检并执行合规升级。
func (m *upgradeManager) Run(ctx context.Context) {
	// 阶段 B：热看门狗确认
	go func() {
		timer := time.NewTimer(m.commitGrace)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			committed, err := upgrade.CommitPending(m.stateDir)
			if err != nil {
				logger.Warn("升级看门狗提交失败", "err", err)
				return
			}
			if committed != nil {
				logger.Info("升级看门狗健康确认通过，已正式提交新版本",
					"component", committed.Component,
					"from", committed.FromVersion,
					"to", committed.ToVersion)
				_ = upgrade.SaveStatus(m.stateDir, upgrade.StatusRecord{
					LastCheckAt:    time.Now().Unix(),
					LastResult:     "committed",
					CurrentVersion: utils.AppVersion,
				})
			}
		}
	}()

	// 首次巡检随机延迟 3–10 分钟，避免全网节点同时打爆 ctl.mynet.club
	initialDelay := 3*time.Minute + randomJitter(7*time.Minute)
	initTimer := time.NewTimer(initialDelay)
	defer initTimer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-initTimer.C:
			m.tickOnce()
			pol, _ := upgrade.LoadPolicy(m.confDir)
			nextInterval := time.Duration(pol.CheckIntervalHours)*time.Hour + randomJitter(30*time.Minute)
			if nextInterval < 15*time.Minute {
				nextInterval = time.Hour
			}
			initTimer.Reset(nextInterval)
		}
	}
}

func (m *upgradeManager) tickOnce() {
	pol, err := upgrade.LoadPolicy(m.confDir)
	if err != nil || !pol.Enabled || pol.Mode == "manual" {
		return
	}
	if pol.Mode == "silent" && !upgrade.InMaintenanceWindow(time.Now(), pol.MaintenanceWindow) {
		return
	}
	if m.ops == nil {
		return
	}
	run := func() error {
		args := []string{"update", "--channel", pol.Channel, "--component", "all"}
		if pol.Mode == "silent" {
			args = append(args, "--silent")
		} else {
			args = append(args, "--check")
		}
		out, err := m.ops(args)
		m.recordExecResult(pol.Mode, out, err)
		return nil
	}
	if m.tryExclusive != nil {
		_ = m.tryExclusive(run)
	} else {
		_ = run()
	}
}

// Status 返回当前升级策略、巡检结果与看门狗状态。
func (m *upgradeManager) Status() localapi.UpgradeStatusResponse {
	m.mu.Lock()
	defer m.mu.Unlock()
	pol, _ := upgrade.LoadPolicy(m.confDir)
	st := upgrade.LoadStatus(m.stateDir)
	agentProd := st.AgentProduct
	if agentProd == "" {
		if p, err := upgrade.InstalledAgentProduct(); err == nil {
			agentProd = p
		}
	}
	var compStates map[string]localapi.UpgradeComponentStatus
	if len(st.ComponentStates) > 0 {
		compStates = make(map[string]localapi.UpgradeComponentStatus, len(st.ComponentStates))
		for k, v := range st.ComponentStates {
			compStates[k] = localapi.UpgradeComponentStatus{
				Component:        v.Component,
				Product:          v.Product,
				State:            v.State,
				CurrentVersion:   v.CurrentVersion,
				AvailableVersion: v.AvailableVersion,
				Message:          v.Message,
				Error:            v.Error,
			}
		}
	}
	mcpDigest := localapi.MCPToolsDigest()
	guiTreeSHA := localapi.EmbeddedGUITreeSHA256()
	var helloCopy *upgrade.ClientHello
	var helloResp *localapi.UpgradeClientHelloRequest
	if m.clientHello != nil {
		c := *m.clientHello
		helloCopy = &c
		helloResp = &localapi.UpgradeClientHelloRequest{
			ClientType:       c.ClientType,
			DesktopVersion:   c.DesktopVersion,
			DesktopExePath:   c.DesktopExePath,
			DesktopExeSHA256: c.DesktopExeSHA256,
			TrayBundled:      c.TrayBundled,
		}
	}
	manifest, _ := upgrade.LoadInstalledReleaseManifest(m.prefixDir, upgrade.TrustedReleasePublicKeys)
	align := upgrade.VerifyManifestAlignment(manifest, upgrade.AlignmentOptions{
		BinDir:             m.binDir,
		PrefixDir:          m.prefixDir,
		ConfLocalDir:       filepath.Join(m.confDir, "local"),
		AgentProduct:       agentProd,
		AgentVersion:       utils.AppVersion,
		GUITreeSHA256:      guiTreeSHA,
		MCPProtocolVersion: localapi.MCPProtocolVersion(),
		MCPToolsDigest:     mcpDigest,
		ClientHello:        helloCopy,
	})
	manifestComps := make([]localapi.UpgradeManifestComponentStatus, 0, len(align.Components))
	for _, c := range align.Components {
		manifestComps = append(manifestComps, localapi.UpgradeManifestComponentStatus{
			Name:            c.Name,
			Required:        c.Required,
			Aligned:         c.Aligned,
			ExpectedVersion: c.ExpectedVersion,
			ActualVersion:   c.ActualVersion,
			ExpectedSHA256:  c.ExpectedSHA256,
			ActualSHA256:    c.ActualSHA256,
			Delivery:        c.Delivery,
			Reason:          c.Reason,
		})
	}
	manifestLoaded := align.ManifestLoaded
	manifestAligned := align.Aligned
	installMode := align.InstallMode
	installedProdVer := align.ProductVersion
	{
		v2Root := m.v2Root
		if v2Root == "" {
			v2Root = upgrade.InstallRootV2()
		}
		receipt, _ := upgrade.LoadInstallReceiptV2(v2Root)
		v2Comps, v2ProductVer, v2InstallMode := buildV2ComponentStatuses(v2Root, helloCopy, receipt)
		// Desktop and Lite share the same embedded daemon. Its build tags
		// cannot distinguish the installed product reported to the WebUI.
		if len(v2Comps) > 0 && receipt.InstallMode == "native-v2" && (receipt.Edition == "mynet" || receipt.Edition == "mynet-lite") {
			agentProd = receipt.Edition
		}
		if len(v2Comps) > 0 {
			// Keep installer diagnostics, but report versions from the active generation.
			for _, row := range v2Comps {
				found := false
				for i := range manifestComps {
					if manifestComps[i].Name == row.Name {
						manifestComps[i].ActualVersion = row.ActualVersion
						manifestComps[i].Delivery = row.Delivery
						found = true
						break
					}
				}
				if !found {
					manifestComps = append(manifestComps, row)
				}
			}
			if !manifestLoaded {
				manifestAligned = true
			}
			manifestLoaded = true
		}
		if v2ProductVer != "" && (len(v2Comps) > 0 || installedProdVer == "") {
			installedProdVer = v2ProductVer
		}
		if v2InstallMode != "" && (len(v2Comps) > 0 || installMode == "") {
			installMode = v2InstallMode
		}
	}
	if installedProdVer == "" {
		installedProdVer = utils.AppVersion
	}
	return localapi.UpgradeStatusResponse{
		ReleaseBuild:            utils.ReleaseBuild,
		Enabled:                 pol.Enabled,
		Channel:                 pol.Channel,
		Mode:                    pol.Mode,
		CheckIntervalHours:      pol.CheckIntervalHours,
		MaintenanceWindow:       pol.MaintenanceWindow,
		PinnedVersion:           pol.PinnedVersion,
		RequireSignature:        pol.RequireSignature,
		CurrentVersion:          utils.AppVersion,
		AvailableVersion:        st.AvailableVersion,
		AgentProduct:            agentProd,
		LastCheckAt:             st.LastCheckAt,
		LastResult:              st.LastResult,
		LastError:               st.LastError,
		PendingRollback:         st.Pending != nil,
		Components:              st.Components,
		ComponentStates:         compStates,
		InstallMode:             installMode,
		InstalledProductVersion: installedProdVer,
		TargetProductVersion:    st.AvailableVersion,
		ManifestLoaded:          manifestLoaded,
		ManifestAligned:         manifestAligned,
		MisalignedComponents:    align.Misaligned,
		ManifestComponents:      manifestComps,
		MCPToolsDigest:          mcpDigest,
		GUITreeSHA256:           guiTreeSHA,
		ClientHello:             helloResp,
	}
}

// buildV2ComponentStatuses projects active v2 generation packages and install
// receipt metadata into read-only component rows so GUI/Desktop dialogs display
// every installed small package alongside the bundle baseline version.
func buildV2ComponentStatuses(v2Root string, hello *upgrade.ClientHello, receipt upgrade.InstallReceiptV2) ([]localapi.UpgradeManifestComponentStatus, string, string) {
	if strings.TrimSpace(v2Root) == "" {
		return nil, "", ""
	}
	nativeVer := strings.TrimPrefix(strings.TrimSpace(receipt.NativeVersion), "v")
	installMode := strings.TrimSpace(receipt.InstallMode)
	gen, err := upgrade.LoadGenerationV2(v2Root)
	if err != nil || gen.ID == "" || len(gen.Packages) == 0 {
		return nil, nativeVer, installMode
	}
	order := []struct {
		pkg string
		key string
	}{
		{"mynet-desktop", "desktop_shell"},
		{"mynet-agent", "agent"},
		{"mynet-gui", "embedded_gui"},
		{"mynet-tray", "tray"},
		{"gnb", "gnb"},
		{"utc-client", "utc"},
		{"mynet-updater", "updater"},
		{"luci-app-mynet", "luci"},
	}
	rows := make([]localapi.UpgradeManifestComponentStatus, 0, len(gen.Packages)+1)
	// After an Agent restart the desktop may not have sent another hello yet.
	shellVersion := ""
	if receipt.Edition == "mynet" {
		shellVersion = nativeVer
	}
	if hello != nil && hello.ClientType == "desktop" && strings.TrimSpace(hello.DesktopVersion) != "" {
		shellVersion = strings.TrimPrefix(strings.TrimSpace(hello.DesktopVersion), "v")
	}
	if _, packaged := gen.Packages["mynet-desktop"]; !packaged && shellVersion != "" {
		rows = append(rows, localapi.UpgradeManifestComponentStatus{
			Name: "desktop_shell", Required: true, Aligned: true, ActualVersion: shellVersion, Delivery: "v2",
		})
	}
	for _, item := range order {
		rel, ok := gen.Packages[item.pkg]
		if !ok {
			continue
		}
		ver := strings.TrimPrefix(strings.TrimSpace(rel.Version), "v")
		if item.key == "desktop_shell" || item.key == "tray" {
			ver = strings.TrimSuffix(ver, "+online.1")
		}
		if ver == "" {
			continue
		}
		rows = append(rows, localapi.UpgradeManifestComponentStatus{
			Name:          item.key,
			Required:      true,
			Aligned:       true,
			ActualVersion: ver,
			Delivery:      "v2",
		})
	}
	if ver := bundledXferVersion(v2Root, gen.Packages["mynet-agent"]); ver != "" {
		rows = append(rows, localapi.UpgradeManifestComponentStatus{
			Name: "xfer", Required: true, Aligned: true, ActualVersion: ver, Delivery: "bundled_in_agent",
		})
	}
	productVer := strings.TrimPrefix(strings.TrimSpace(receipt.EffectiveVersion), "v")
	if productVer == "" || receipt.Generation != gen.ID {
		// Older receipts may still point to the original installer generation.
		productVer = strings.TrimPrefix(strings.TrimSpace(gen.Packages["mynet-agent"].Version), "v")
	}
	if productVer == "" {
		productVer = nativeVer
	}
	return rows, productVer, installMode
}

// CheckNow 立即执行一次只读版本检查（不落盘替换）。
func (m *upgradeManager) CheckNow() (localapi.UpgradeStatusResponse, error) {
	return m.checkComponent("all")
}
func (m *upgradeManager) checkComponent(component string) (localapi.UpgradeStatusResponse, error) {
	comp := strings.ToLower(strings.TrimSpace(component))
	if comp == "" {
		comp = "all"
	}
	switch comp {
	case "all", "align", "agent", "mynet", "gnb", "utc", "tray", "tips_kb":
	default:
		return m.Status(), fmt.Errorf("invalid component %q (want all|align|agent|mynet|gnb|utc|tray|tips_kb)", comp)
	}
	pol, _ := upgrade.LoadPolicy(m.confDir)
	if m.ops == nil {
		return m.Status(), fmt.Errorf("executor unavailable")
	}
	out, err := m.ops([]string{"update", "--check", "--channel", pol.Channel, "--component", comp})
	if m.recordExecResult("check", out, err) {
		return m.Status(), nil
	}
	return m.Status(), err
}

// Configure 更新 $MYNET_HOME/conf/upgrade.json 并返回最新状态。
func (m *upgradeManager) Configure(patch localapi.UpgradeConfigPatch) (localapi.UpgradeStatusResponse, error) {
	m.mu.Lock()
	pol, _ := upgrade.LoadPolicy(m.confDir)
	if patch.Enabled != nil {
		pol.Enabled = *patch.Enabled
	}
	if patch.Channel != nil {
		ch := strings.ToLower(strings.TrimSpace(*patch.Channel))
		if ch != "stable" && ch != "beta" && ch != "dev" {
			m.mu.Unlock()
			return localapi.UpgradeStatusResponse{}, fmt.Errorf("invalid channel %q (want stable|beta|dev)", ch)
		}
		pol.Channel = ch
	}
	if patch.Mode != nil {
		mode := strings.ToLower(strings.TrimSpace(*patch.Mode))
		if mode != "silent" && mode != "notify" && mode != "manual" {
			m.mu.Unlock()
			return localapi.UpgradeStatusResponse{}, fmt.Errorf("invalid mode %q (want silent|notify|manual)", mode)
		}
		pol.Mode = mode
	}
	if patch.CheckIntervalHours != nil {
		pol.CheckIntervalHours = *patch.CheckIntervalHours
	}
	if patch.MaintenanceWindow != nil {
		pol.MaintenanceWindow = strings.TrimSpace(*patch.MaintenanceWindow)
	}
	if patch.PinnedVersion != nil {
		pol.PinnedVersion = strings.TrimSpace(*patch.PinnedVersion)
	}
	err := upgrade.SavePolicy(m.confDir, pol)
	m.mu.Unlock()
	if err != nil {
		return localapi.UpgradeStatusResponse{}, err
	}
	return m.Status(), nil
}

// RunNow 通过 mynet update 执行一次受验签与回滚保护的升级。
func (m *upgradeManager) RunNow(channel, component string) (localapi.UpgradeStatusResponse, error) {
	pol, _ := upgrade.LoadPolicy(m.confDir)
	ch := strings.ToLower(strings.TrimSpace(channel))
	if ch == "" {
		ch = pol.Channel
	}
	if ch != "stable" && ch != "beta" && ch != "dev" {
		return m.Status(), fmt.Errorf("invalid channel %q (want stable|beta|dev)", ch)
	}
	comp := strings.ToLower(strings.TrimSpace(component))
	if comp == "" {
		comp = "all"
	}
	switch comp {
	case "all", "align", "agent", "mynet", "gnb", "utc", "tray", "tips_kb":
	default:
		return m.Status(), fmt.Errorf("invalid component %q (want all|align|agent|mynet|gnb|utc|tray|tips_kb)", comp)
	}
	if m.ops == nil {
		return m.Status(), fmt.Errorf("executor unavailable")
	}
	// Local API 的 withConfigMutation 已持有互斥锁，MCP 也走同一路由。
	// 仅后台巡检需要自行调用 tryExclusive。
	out, runErr := m.ops([]string{"update", "--channel", ch, "--component", comp})
	m.recordExecResult("run", out, runErr)
	return m.Status(), runErr
}

// recordExecResult 记录执行器巡检结果；若为「发现新版本」(exit 10) 返回 true。
func (m *upgradeManager) recordExecResult(mode string, out any, err error) bool {
	rec := upgrade.LoadStatus(m.stateDir)
	rec.LastCheckAt = time.Now().Unix()
	rec.CurrentVersion = utils.AppVersion
	stdout := ""
	if mp, ok := out.(map[string]any); ok {
		if s, ok := mp["stdout"].(string); ok {
			stdout = strings.TrimSpace(s)
		}
	}
	updateAvail := false
	if err != nil {
		// `mynet update --check` 发现新版本时按约定返回退出码 10
		if strings.Contains(stdout, "update available:") {
			rec.LastResult = "update_available"
			// 保留 cmdUpdate 已写入的部分组件源错误提示（如 gnb 异常但不阻塞 agent）
			rec.AvailableVersion = parseAvailableVersion(stdout)
			updateAvail = true
		} else {
			rec.LastResult = mode + "_error"
			rec.LastError = err.Error()
			if mp, ok := out.(map[string]any); ok {
				if msg, ok := mp["stderr"].(string); ok && msg != "" {
					rec.LastError = strings.TrimSpace(msg)
				}
			}
		}
	} else {
		rec.LastError = ""
		if strings.Contains(stdout, "agent switch queued:") {
			rec.LastResult = "agent_queued"
		} else if mode == "silent" {
			rec.LastResult = "silent_ok"
		} else {
			rec.LastResult = "up_to_date"
			if mode == "check" || mode == "notify" {
				rec.AvailableVersion = ""
			}
		}
	}
	_ = upgrade.SaveStatus(m.stateDir, rec)
	return updateAvail
}

func parseAvailableVersion(stdout string) string {
	for _, line := range strings.Split(stdout, "\n") {
		if idx := strings.Index(line, "->"); idx >= 0 {
			return strings.TrimSpace(line[idx+2:])
		}
	}
	return ""
}

func randomJitter(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return max / 2
	}
	return time.Duration(binary.BigEndian.Uint64(b[:]) % uint64(max))
}

// Xfer is linked into mynetd. Only the selected Agent's signed package can
// attest its version. Older packages did not record this information.
func bundledXferVersion(root string, rel upgrade.ReleaseV2) string {
	if rel.ManifestSHA256 == "" || !filepath.IsLocal(rel.BuildID) || filepath.Base(rel.BuildID) != rel.BuildID {
		return ""
	}
	file := filepath.Join(upgrade.ReleaseDirV2(root, "mynet-agent", rel.BuildID), upgrade.PackageManifestFilenameV2)
	raw, err := os.ReadFile(file)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != rel.ManifestSHA256 {
		return ""
	}
	sig, err := os.ReadFile(file + ".sig")
	if err != nil || upgrade.VerifyRawSignatureV2(upgrade.DomainPackageManifestV2, raw, string(sig), upgrade.TrustedReleasePublicKeys) != nil {
		return ""
	}
	m, err := upgrade.ValidatePackageManifestV2Raw(raw)
	if err != nil || m.Package != "mynet-agent" || m.BuildID != rel.BuildID || m.Version != rel.Version || m.Sources["mynet_xfer"] == "" {
		return ""
	}
	return m.Provides["xfer"].Version
}
