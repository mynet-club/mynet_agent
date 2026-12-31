package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/mynet-club/mynet_agent/mynet/utc/enrollment"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/utc/endpoint"
	"github.com/mynet-club/mynet_agent/mynetd/localapi"
	"github.com/mynet-club/mynet_agent/shared/logger"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

func utcConfigPath() string {
	if path := os.Getenv("MYNET_UTC_CONFIG"); path != "" {
		return path
	}
	return filepath.Join(utils.GetMyNetHome(), "conf", "utc", "utcd.conf")
}

func utcFileExists(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

func utcBinaryPath() string {
	name := "utcd"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(utils.PrefixBinDir(), name)
}

func firstExistingRegularFile(candidates ...string) string {
	for _, p := range candidates {
		if utcFileExists(p) {
			return p
		}
	}
	return ""
}

func ensureUTCRefs(refsPath string) (endpoint.Refs, error) {
	refs, err := endpoint.LoadRefs(refsPath)
	if err == nil {
		return refs, nil
	}
	if !os.IsNotExist(err) {
		return refs, fmt.Errorf("读取 utcd.refs 失败: %w", err)
	}
	dir := filepath.Dir(refsPath)
	identityRef := firstExistingRegularFile(
		filepath.Join(dir, "identity.ref"),
		filepath.Join(dir, "client.identity"),
	)
	trustRef := firstExistingRegularFile(
		filepath.Join(dir, "trust.ref"),
		filepath.Join(dir, "client.trust"),
	)
	materialRef := firstExistingRegularFile(
		filepath.Join(dir, "material.ref"),
		filepath.Join(dir, "material.conf"),
	)
	if identityRef == "" || trustRef == "" || materialRef == "" {
		return refs, fmt.Errorf("缺少本机 UTC 根引用文件 %s（需先下发 identity.ref / trust.ref / material.ref 到 %s）", refsPath, dir)
	}
	stateDir := filepath.Join(utils.GetMyNetHome(), "state", "utc")
	if mkErr := os.MkdirAll(stateDir, 0o700); mkErr != nil {
		return refs, fmt.Errorf("创建 UTC 状态目录失败: %w", mkErr)
	}
	content := fmt.Sprintf("identity_ref=%s\ntrust_ref=%s\nmaterial_ref=%s\nstate_dir=%s\n",
		identityRef, trustRef, materialRef, stateDir)
	if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
		return refs, fmt.Errorf("创建 UTC 配置目录失败: %w", mkErr)
	}
	if wErr := enrollment.WriteFileAtomicPerm(refsPath, []byte(content), 0o600); wErr != nil {
		return refs, fmt.Errorf("自动写入 utcd.refs 失败: %w", wErr)
	}
	return endpoint.LoadRefs(refsPath)
}

func startUTCEndpoint(ctx context.Context, observe func(int)) func() {
	explicit := os.Getenv("MYNET_UTC_CONFIG") != ""
	path := utcConfigPath()
	info, err := os.Lstat(path)
	if err != nil {
		if explicit || !os.IsNotExist(err) {
			logger.Error("UTC endpoint 配置不可读，未启动", "path", path, "err", err)
		}
		return nil
	}
	if !info.Mode().IsRegular() {
		logger.Error("UTC endpoint 配置不是普通文件，未启动", "path", path)
		return nil
	}
	file, err := os.Open(path)
	if err != nil {
		logger.Error("UTC endpoint 配置不可读，未启动", "path", path, "err", err)
		return nil
	}
	if err := file.Close(); err != nil {
		logger.Error("UTC endpoint 配置关闭失败，未启动", "path", path, "err", err)
		return nil
	}
	binary := utcBinaryPath()
	childCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := endpoint.RunWithProcess(childCtx, binary, path, func(format string, args ...any) {
			logger.Info("UTC endpoint: " + fmt.Sprintf(format, args...))
		}, observe); err != nil && childCtx.Err() == nil {
			logger.Error("UTC endpoint 退出", "err", err)
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

type utcToggleState struct {
	Enabled bool `json:"enabled"`
}

// PairSyncer writes one local pair intent back to the cloud and returns the
// authorization outcome. nil means the cloud path is not wired yet: intents
// stay "pending" and never flip gnb to mode=2 on their own.
type PairSyncer func(ctx context.Context, peerID uint64, on bool) (result, reason string, err error)

// utcManager owns the local UTC acceleration toggle and supervises the single
// utcd child process configured by utcd.conf (ADR-0037 一端一配).
type utcManager struct {
	pairMu       sync.Mutex // serialize intent file load/update across independent request stores
	bundleMu     sync.Mutex // serialize registration and configuration snapshots
	mu           sync.Mutex
	parent       context.Context
	statePath    string
	enabled      bool
	endpointStop func()
	childPID     int
	pairSyncer   PairSyncer
}

func newUTCManager(parent context.Context) *utcManager {
	return &utcManager{
		parent:    parent,
		statePath: filepath.Join(utils.LocalConfDir(), "utc_state.json"),
	}
}

// SetPairSyncer injects the cloud write-back path (composition root).
func (m *utcManager) SetPairSyncer(sync PairSyncer) {
	m.mu.Lock()
	m.pairSyncer = sync
	m.mu.Unlock()
}

// stateDir resolves the utcd state directory (pairs/bridge.status live there).
func (m *utcManager) stateDir() string {
	if summary, err := endpoint.ParseConfig(utcConfigPath()); err == nil {
		if dir := strings.TrimSpace(summary.StateDir); dir != "" {
			return dir
		}
	}
	for _, dir := range endpoint.DiscoverUTCDStateDirs(utcConfigPath(), utils.GetMyNetHome()) {
		return dir
	}
	return ""
}

// Pairs merges local intents, the gnb utc-v2 projection and the runtime
// lease/bridge state for every peer the node knows about.
func (m *utcManager) Pairs() ([]localapi.UTCPairState, error) {
	home := utils.GetMyNetHome()
	stateDir := m.stateDir()
	now := uint64(time.Now().Unix())
	_, localID := utils.ActiveNodeInfo()
	paths := endpoint.DiscoverUTCConfPaths(home)
	if len(paths) == 0 {
		// No projection yet: still surface local intents as pending.
		paths = []string{filepath.Join(home, "conf", "local", ".utc.conf.absent")}
	}
	out := make([]localapi.UTCPairState, 0, 4)
	seen := make(map[uint64]bool, 4)
	for _, conf := range paths {
		views, err := endpoint.BuildPairViews(stateDir, conf, home, now)
		if err != nil {
			return nil, err
		}
		for _, view := range views {
			if view.LocalID != 0 && localID != "" && strconv.FormatUint(view.LocalID, 10) != localID {
				continue
			}
			if seen[view.PeerID] {
				continue
			}
			seen[view.PeerID] = true
			out = append(out, localapi.UTCPairState{
				PeerID:      view.PeerID,
				PairID:      view.PairID,
				PairGen:     view.PairGen,
				Intent:      view.Intent,
				IntentState: view.IntentState,
				Mode:        view.Mode,
				BridgeUp:    view.BridgeUp,
				LeaseValid:  view.LeaseValid,
				ExpiresAt:   view.ExpiresAt,
				State:       view.State,
				Reason:      view.Reason,
				UpdatedAt:   view.UpdatedAt,
			})
		}
	}
	// A passive endpoint may already have a live bridge before GNB exports
	// a row. Never override a projection (including DIRECT) or a local intent.
	if id, err := strconv.ParseUint(localID, 10, 64); err == nil && id != 0 {
		st := m.Status()
		m.mu.Lock()
		pid := m.childPID
		m.mu.Unlock()
		if st.Configured && st.Enabled && st.Running {
			missing := make(map[uint64]uint64)
			for _, p := range st.Peers {
				if !seen[p.TransportID] {
					missing[p.TransportID] = p.PairID
				}
			}
			for _, v := range endpoint.PassiveBridges(stateDir, id, now, pid, missing) {
				out = append(out, localapi.UTCPairState{
					PeerID: v.PeerID, PairID: v.PairID, PairGen: v.PairGen,
					BridgeUp: true, LeaseValid: true, ExpiresAt: v.ExpiresAt,
					State: v.State, Reason: v.Reason,
				})
			}
		}
	}
	return out, nil
}

// SetPairIntentResult records the cloud outcome so the local view can show
// rejected/pending reasons without inventing an execution state.
func (m *utcManager) SetPairIntentResult(peerID uint64, result, reason string) error {
	m.pairMu.Lock()
	defer m.pairMu.Unlock()
	if peerID == 0 {
		return errors.New("peer_id must not be 0")
	}
	if result != endpoint.PairResultPending && result != endpoint.PairResultRejected {
		return fmt.Errorf("result must be %q or %q", endpoint.PairResultPending, endpoint.PairResultRejected)
	}
	store, err := endpoint.LoadPairIntents(utils.GetMyNetHome())
	if err != nil {
		return err
	}
	_, err = store.SetResult(peerID, result, reason, time.Now().Unix())
	return err
}

// SetPairIntent records the user's desire locally, then asks the cloud to
// create/revoke the pair. Execution still comes from the next projection.
func (m *utcManager) SetPairIntent(peerID uint64, on bool) (localapi.UTCLocalStatus, error) {
	m.pairMu.Lock()
	defer m.pairMu.Unlock()
	home := utils.GetMyNetHome()
	store, err := endpoint.LoadPairIntents(home)
	if err != nil {
		return m.Status(), err
	}
	now := time.Now().Unix()
	// Do not race a topology commit or hold the configuration lock across cloud I/O.
	m.bundleMu.Lock()
	_, err = store.Set(peerID, on, now)
	m.bundleMu.Unlock()
	if err != nil {
		return m.Status(), err
	}
	result, reason := endpoint.PairResultPending, "cloud_sync_pending"
	m.mu.Lock()
	sync := m.pairSyncer
	m.mu.Unlock()
	if sync != nil {
		ctx, cancel := context.WithTimeout(m.parent, 15*time.Second)
		gotResult, gotReason, syncErr := sync(ctx, peerID, on)
		cancel()
		switch {
		case syncErr != nil:
			reason = syncErr.Error()
		case gotResult != "":
			result, reason = gotResult, gotReason
		}
	}
	if _, err := store.SetResult(peerID, result, reason, time.Now().Unix()); err != nil {
		return m.Status(), err
	}
	return m.Status(), nil
}

func (m *utcManager) loadIntent() (bool, bool) {
	raw, err := os.ReadFile(m.statePath)
	if err != nil {
		return false, false
	}
	var st utcToggleState
	if err := json.Unmarshal(raw, &st); err != nil {
		return false, false
	}
	return st.Enabled, true
}

func (m *utcManager) saveIntent(enabled bool) error {
	raw, err := json.Marshal(utcToggleState{Enabled: enabled})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.statePath), 0o700); err != nil {
		return err
	}
	return os.WriteFile(m.statePath, raw, 0o600)
}

func (m *utcManager) StartIfEnabled() {
	m.bundleMu.Lock()
	defer m.bundleMu.Unlock()
	configured := utcFileExists(utcConfigPath())
	enabled, ok := m.loadIntent()
	if !ok {
		enabled = configured
	}
	m.mu.Lock()
	m.enabled = enabled
	m.mu.Unlock()
	if enabled && configured {
		m.startRuntime()
	}
}

func (m *utcManager) SetEnabled(enabled bool) (localapi.UTCLocalStatus, error) {
	m.bundleMu.Lock()
	defer m.bundleMu.Unlock()
	return m.setEnabledLocked(enabled)
}

func (m *utcManager) setEnabledLocked(enabled bool) (localapi.UTCLocalStatus, error) {
	if enabled && !utcFileExists(utcConfigPath()) {
		return m.Status(), errors.New("UTC 未配置：未找到 utcd.conf")
	}
	if enabled && !utcFileExists(utcBinaryPath()) {
		return m.Status(), fmt.Errorf("未找到 utcd 程序：%s（请重新安装包含 UTC 组件的新版）", utcBinaryPath())
	}
	if err := m.saveIntent(enabled); err != nil {
		return m.Status(), fmt.Errorf("保存 UTC 开关状态失败: %w", err)
	}
	m.mu.Lock()
	m.enabled = enabled
	m.mu.Unlock()
	if enabled {
		m.startRuntime()
	} else {
		m.stopRuntime()
	}
	return m.Status(), nil
}

func (m *utcManager) startRuntime() {
	m.mu.Lock()
	defer m.mu.Unlock()
	// The supervisor owns retries even when no child is live. Starting
	// another supervisor during backoff would duplicate the next launch.
	if m.enabled && m.parent.Err() == nil && m.endpointStop == nil && utcFileExists(utcConfigPath()) {
		m.endpointStop = startUTCEndpoint(m.parent, func(pid int) {
			m.mu.Lock()
			m.childPID = pid
			m.mu.Unlock()
		})
	}
}

func (m *utcManager) Stop() {
	m.bundleMu.Lock()
	defer m.bundleMu.Unlock()
	m.stopRuntime()
}

func (m *utcManager) stopRuntime() {
	m.mu.Lock()
	stop := m.endpointStop
	m.endpointStop = nil
	m.mu.Unlock()
	if stop != nil {
		stop()
	}
}

func utcRefsPath() string {
	if path := os.Getenv("MYNET_UTC_REFS"); path != "" {
		return path
	}
	return filepath.Join(utils.GetMyNetHome(), "conf", "utc", "utcd.refs")
}

func (m *utcManager) Sync(req localapi.UTCSyncRequest) (localapi.UTCLocalStatus, error) {
	m.bundleMu.Lock()
	defer m.bundleMu.Unlock()
	return m.syncLocked(req)
}

func (m *utcManager) syncLocked(req localapi.UTCSyncRequest) (localapi.UTCLocalStatus, error) {
	refsPath := utcRefsPath()
	refs, err := ensureUTCRefs(refsPath)
	if err != nil {
		return m.Status(), err
	}
	defaultTarget := endpoint.ResolveLocalGNBUDPTarget(utils.GetMyNetHome())
	peers := make([]endpoint.PeerSummary, 0, len(req.Peers))
	for _, p := range req.Peers {
		target := strings.TrimSpace(p.UDPTarget)
		if target == "" {
			target = defaultTarget
		}
		peers = append(peers, endpoint.PeerSummary{
			Name:        p.Name,
			TransportID: p.TransportID,
			UDPBind:     p.UDPBind,
			UDPTarget:   target,
		})
	}
	rendered, err := endpoint.RenderLocalControlConfig(refs, req.EdgeCandidates, req.EdgeCandidatePins, peers)
	if err != nil {
		return m.Status(), fmt.Errorf("渲染 utcd.conf 失败: %w", err)
	}
	if err := endpoint.WriteConfigAtomic(utcConfigPath(), rendered); err != nil {
		return m.Status(), fmt.Errorf("写入 utcd.conf 失败: %w", err)
	}

	m.mu.Lock()
	shouldRestart := m.enabled
	m.mu.Unlock()
	if shouldRestart {
		m.stopRuntime()
		m.startRuntime()
	}
	return m.Status(), nil
}

func (m *utcManager) Status() localapi.UTCLocalStatus {
	m.mu.Lock()
	enabled := m.enabled
	running := m.childPID != 0
	m.mu.Unlock()

	path := utcConfigPath()
	configured := utcFileExists(path)
	refs, refsErr := endpoint.LoadRefs(utcRefsPath())
	ready := refsErr == nil && utcFileExists(refs.IdentityRef) && utcFileExists(refs.TrustRef) && utcFileExists(refs.MaterialRef)
	status := localapi.UTCLocalStatus{
		Enabled:        enabled,
		Configured:     configured,
		RefsReady:      ready,
		Running:        running,
		EdgeCandidates: []string{},
		Peers:          []localapi.UTCPeerState{},
	}
	if !configured {
		return status
	}
	status.ConfigPath = path
	summary, err := endpoint.ParseConfig(path)
	if err != nil {
		status.LastError = err.Error()
		status.Configured = false
		return status
	}
	// Standalone configurations can run without an enrollment manifest.
	// Managed configurations need a fresh Sync after a generation switch.
	if !os.IsNotExist(refsErr) && (!ready || summary.IdentityRef != refs.IdentityRef || summary.MaterialRef != refs.MaterialRef || summary.TrustRef != refs.TrustRef) {
		status.Configured = false
	}
	status.ConfigVersion = summary.ConfigVersion
	status.StateDir = summary.StateDir
	if len(summary.EdgeCandidates) > 0 {
		status.EdgeCandidates = summary.EdgeCandidates
	}
	for _, p := range summary.Peers {
		status.Peers = append(status.Peers, localapi.UTCPeerState{
			Name:        p.Name,
			TransportID: p.TransportID,
			UDPBind:     p.UDPBind,
			UDPTarget:   p.UDPTarget,
			PairID:      p.PairID,
			Side:        p.Side,
		})
	}
	return status
}
