package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/mynet-club/mynet_agent/mynetd/localapi"
	"github.com/mynet-club/mynet_agent/shared/logger"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

const (
	defaultUTCRelayPort          uint16 = 19447
	defaultUTCRelayBandwidthMbps uint32 = 15
	defaultUTCRelayMaxPairs      uint32 = 8
	endpointWatchInterval               = 15 * time.Second
	endpointDebounceWindow              = 5 * time.Second
)

// EndpointReporter 上报动态公网 IP 变更后的新 endpoint 到云端（PUT /api/v1/utc/personal-relays/{edgeId}/endpoint）。
type EndpointReporter func(ctx context.Context, edgeID uint64, ipv6Endpoint, ipv4Endpoint string) error

type utcRelayState struct {
	Enabled          bool   `json:"enabled"`
	EdgeID           uint64 `json:"edge_id,omitempty"`
	CoreEndpoint     string `json:"core_endpoint,omitempty"`
	ListenPort       uint16 `json:"listen_port"`
	BandwidthMbps    uint32 `json:"bandwidth_mbps"`
	MaxPairs         uint32 `json:"max_pairs"`
	IPv4ExternalPort uint16 `json:"ipv4_external_port,omitempty"`
	IPv4HostOverride string `json:"ipv4_host_override,omitempty"`
}

// utcRelayManager 托管个人 UTC 加密中转进程（utc-edge），独立于 utcd，
// 并负责公网 IPv6/IPv4 变更防抖监听与 OpenWrt fw4 端口自动放行。
type utcRelayManager struct {
	mu               sync.Mutex
	parent           context.Context
	statePath        string
	configPath       string
	state            utcRelayState
	running          bool
	procStop         func()
	fwManaged        bool
	lastEndpoint     string
	lastSyncAt       string
	lastError        string
	egressIP         *egressIPCache
	endpointReporter EndpointReporter
	detectIPv6       func() string
	isOpenWrt        func() bool
	fwRun            fwRunner
}

func utcRelayConfigPath() string {
	if p := os.Getenv("MYNET_UTC_RELAY_CONFIG"); p != "" {
		return p
	}
	return filepath.Join(utils.GetMyNetHome(), "conf", "utc", "edge.conf")
}

func newUTCRelayManager(parent context.Context, egress *egressIPCache) *utcRelayManager {
	m := &utcRelayManager{
		parent:     parent,
		statePath:  filepath.Join(utils.LocalConfDir(), "utc_relay_state.json"),
		configPath: utcRelayConfigPath(),
		state: utcRelayState{
			ListenPort:    defaultUTCRelayPort,
			BandwidthMbps: defaultUTCRelayBandwidthMbps,
			MaxPairs:      defaultUTCRelayMaxPairs,
		},
		egressIP:   egress,
		detectIPv6: detectGlobalIPv6,
		isOpenWrt:  isOpenWrtHost,
		fwRun:      defaultFWRunner,
	}
	m.loadState()
	return m
}

func (m *utcRelayManager) SetEndpointReporter(fn EndpointReporter) {
	m.mu.Lock()
	m.endpointReporter = fn
	m.mu.Unlock()
}

func (m *utcRelayManager) loadState() {
	raw, err := os.ReadFile(m.statePath)
	if err != nil {
		return
	}
	var st utcRelayState
	if err := json.Unmarshal(raw, &st); err != nil {
		return
	}
	if st.ListenPort == 0 {
		st.ListenPort = defaultUTCRelayPort
	}
	if st.BandwidthMbps == 0 {
		st.BandwidthMbps = defaultUTCRelayBandwidthMbps
	}
	if st.MaxPairs == 0 {
		st.MaxPairs = defaultUTCRelayMaxPairs
	}
	m.state = st
}

func (m *utcRelayManager) saveStateLocked() error {
	raw, err := json.MarshalIndent(m.state, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.statePath), 0o700); err != nil {
		return err
	}
	return os.WriteFile(m.statePath, raw, 0o600)
}

func (m *utcRelayManager) StartIfEnabled() {
	m.mu.Lock()
	enabled := m.state.Enabled
	cfgExists := utcFileExists(m.configPath)
	port := m.state.ListenPort
	m.mu.Unlock()

	if enabled && cfgExists {
		managed, err := syncOpenWrtUTCRelayFirewall(true, port, m.isOpenWrt, m.fwRun)
		m.mu.Lock()
		m.fwManaged = managed
		if err != nil {
			m.lastError = err.Error()
		}
		m.mu.Unlock()
		m.startProcess()
	}
	go m.watchEndpointChanges(m.parent)
}

func (m *utcRelayManager) SetEnabled(enabled bool) (localapi.UTCRelayLocalStatus, error) {
	m.mu.Lock()
	cfgExists := utcFileExists(m.configPath)
	port := m.state.ListenPort
	m.mu.Unlock()

	if enabled && !cfgExists {
		return m.Status(), errors.New("个人 UTC 中转未配置：未找到 edge.conf")
	}

	managed, fwErr := syncOpenWrtUTCRelayFirewall(enabled, port, m.isOpenWrt, m.fwRun)

	m.mu.Lock()
	m.state.Enabled = enabled
	m.fwManaged = managed
	if fwErr != nil {
		m.lastError = fwErr.Error()
		logger.Warn("OpenWrt fw4 规则同步失败", "enabled", enabled, "port", port, "err", fwErr)
	} else {
		m.lastError = ""
	}
	saveErr := m.saveStateLocked()
	m.mu.Unlock()

	if saveErr != nil {
		return m.Status(), fmt.Errorf("保存个人中转状态失败: %w", saveErr)
	}
	if enabled {
		m.startProcess()
	} else {
		m.Stop()
	}
	return m.Status(), nil
}

func (m *utcRelayManager) Configure(req localapi.UTCRelayConfigRequest) (localapi.UTCRelayLocalStatus, error) {
	m.mu.Lock()
	if req.EdgeID > 0 {
		m.state.EdgeID = req.EdgeID
	}
	if strings.TrimSpace(req.CoreEndpoint) != "" {
		m.state.CoreEndpoint = strings.TrimSpace(req.CoreEndpoint)
	}
	if req.ListenPort > 0 {
		m.state.ListenPort = req.ListenPort
	}
	if req.BandwidthMbps > 0 {
		m.state.BandwidthMbps = req.BandwidthMbps
	}
	if req.MaxPairs > 0 {
		m.state.MaxPairs = req.MaxPairs
	}
	if req.IPv4ExternalPort > 0 {
		m.state.IPv4ExternalPort = req.IPv4ExternalPort
	}
	if req.IPv4HostOverride != "" {
		m.state.IPv4HostOverride = strings.TrimSpace(req.IPv4HostOverride)
	}
	st := m.state
	cfgPath := m.configPath
	saveErr := m.saveStateLocked()
	m.mu.Unlock()

	if saveErr != nil {
		return m.Status(), saveErr
	}

	// 若本机已存在 edge.conf，则原地更新 limits.bandwidth_mbps 与 listen_endpoint，保留身份/信任引用
	if utcFileExists(cfgPath) {
		if err := patchEdgeConfLimits(cfgPath, st.BandwidthMbps, st.ListenPort); err != nil {
			return m.Status(), err
		}
		if st.Enabled {
			m.Stop()
			m.startProcess()
		}
	}
	return m.Status(), nil
}

func (m *utcRelayManager) startProcess() {
	m.mu.Lock()
	if m.running || !utcFileExists(m.configPath) {
		m.mu.Unlock()
		return
	}
	cfgPath := m.configPath
	childCtx, cancel := context.WithCancel(m.parent)
	done := make(chan struct{})
	m.running = true
	m.procStop = func() {
		cancel()
		<-done
	}
	m.mu.Unlock()

	go func() {
		defer close(done)
		name := "utc-edge"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		binary := filepath.Join(utils.PrefixBinDir(), name)
		backoff := time.Second
		for childCtx.Err() == nil {
			cmd := exec.CommandContext(childCtx, binary, "--config", cfgPath)
			err := cmd.Run()
			if childCtx.Err() != nil {
				return
			}
			logger.Warn("个人 UTC 中转 utc-edge 退出，退避重试", "err", err, "backoff", backoff)
			m.mu.Lock()
			if err != nil {
				m.lastError = err.Error()
			}
			m.mu.Unlock()
			select {
			case <-childCtx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 30*time.Second {
				backoff *= 2
			}
		}
	}()
}

func (m *utcRelayManager) Stop() {
	m.mu.Lock()
	stop := m.procStop
	m.procStop = nil
	m.running = false
	m.mu.Unlock()
	if stop != nil {
		stop()
	}
}

func (m *utcRelayManager) Status() localapi.UTCRelayLocalStatus {
	m.mu.Lock()
	st := m.state
	running := m.running
	fwManaged := m.fwManaged
	lastSync := m.lastSyncAt
	lastErr := m.lastError
	cfgPath := m.configPath
	detectV6 := m.detectIPv6
	m.mu.Unlock()

	v6 := ""
	if detectV6 != nil {
		v6 = detectV6()
	}
	v4 := m.egressIP.Get()
	if st.IPv4HostOverride != "" {
		v4 = st.IPv4HostOverride
	}
	v6Ep, v4Ep := buildPersonalRelayEndpoints(v6, st.ListenPort, v4, st.IPv4ExternalPort)
	curEp := joinNonEmpty(",", v6Ep, v4Ep)

	return localapi.UTCRelayLocalStatus{
		Enabled:          st.Enabled,
		Configured:       utcFileExists(cfgPath),
		Running:          running,
		EdgeID:           st.EdgeID,
		ConfigPath:       cfgPath,
		ListenPort:       st.ListenPort,
		BandwidthMbps:    st.BandwidthMbps,
		MaxPairs:         st.MaxPairs,
		DetectedIPv6:     v6,
		DetectedIPv4:     v4,
		IPv4ExternalPort: st.IPv4ExternalPort,
		CurrentEndpoint:  curEp,
		OpenWrtFWManaged: fwManaged,
		LastEndpointSync: lastSync,
		LastError:        lastErr,
	}
}

// watchEndpointChanges 周期监测公网 IPv6/IPv4 变化，防抖 5s 后自动上报刷新云端 endpoint。
func (m *utcRelayManager) watchEndpointChanges(ctx context.Context) {
	ticker := time.NewTicker(endpointWatchInterval)
	defer ticker.Stop()

	var pendingEp string
	var pendingSince time.Time

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.stepEndpointWatch(ctx, time.Now(), &pendingEp, &pendingSince)
		}
	}
}

func (m *utcRelayManager) stepEndpointWatch(ctx context.Context, now time.Time, pendingEp *string, pendingSince *time.Time) {
	m.mu.Lock()
	enabled := m.state.Enabled
	edgeID := m.state.EdgeID
	listenPort := m.state.ListenPort
	v4ExtPort := m.state.IPv4ExternalPort
	v4Override := m.state.IPv4HostOverride
	lastReported := m.lastEndpoint
	reporter := m.endpointReporter
	detectV6 := m.detectIPv6
	m.mu.Unlock()

	if !enabled || edgeID == 0 || reporter == nil {
		return
	}

	v6 := ""
	if detectV6 != nil {
		v6 = detectV6()
	}
	v4 := m.egressIP.Get()
	if v4Override != "" {
		v4 = v4Override
	}
	v6Ep, v4Ep := buildPersonalRelayEndpoints(v6, listenPort, v4, v4ExtPort)
	curEp := joinNonEmpty(",", v6Ep, v4Ep)
	if curEp == "" || curEp == lastReported {
		*pendingEp = ""
		return
	}

	if *pendingEp != curEp {
		*pendingEp = curEp
		*pendingSince = now
		return
	}
	if now.Sub(*pendingSince) < endpointDebounceWindow {
		return
	}

	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	err := reporter(reqCtx, edgeID, v6Ep, v4Ep)
	cancel()

	m.mu.Lock()
	if err != nil {
		m.lastError = err.Error()
		logger.Warn("个人中转动态 IP 刷新失败", "edge_id", edgeID, "endpoint", curEp, "err", err)
	} else {
		m.lastEndpoint = curEp
		m.lastSyncAt = now.UTC().Format(time.RFC3339)
		m.lastError = ""
		*pendingEp = ""
		logger.Info("个人中转动态 IP 已自动刷新", "edge_id", edgeID, "endpoint", curEp)
	}
	m.mu.Unlock()
}

// detectGlobalIPv6 返回本机真实网卡上的首个全局单播 IPv6（2000::/3），
// 过滤 ULA (fc00::/7)、链路本地 (fe80::/10)、回环 (::1) 与虚拟隧道口。
func detectGlobalIPv6() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		name := strings.ToLower(iface.Name)
		if strings.HasPrefix(name, "utun") || strings.HasPrefix(name, "tun") ||
			strings.HasPrefix(name, "gnb") || strings.HasPrefix(name, "wg") ||
			strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "br-") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if isGlobalUnicastIPv6(ip) {
				return ip.String()
			}
		}
	}
	return ""
}

func isGlobalUnicastIPv6(ip net.IP) bool {
	if ip == nil || ip.To4() != nil {
		return false
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return false
	}
	// 全局单播 2000::/3 (高 3 bit == 001)
	return (ip16[0] & 0xE0) == 0x20
}

func buildPersonalRelayEndpoints(ipv6 string, listenPort uint16, ipv4 string, ipv4ExternalPort uint16) (string, string) {
	if listenPort == 0 {
		listenPort = defaultUTCRelayPort
	}
	var v6Ep, v4Ep string
	if ip := net.ParseIP(strings.TrimSpace(ipv6)); isGlobalUnicastIPv6(ip) {
		v6Ep = fmt.Sprintf("[%s]:%d", ip.String(), listenPort)
	}
	if strings.TrimSpace(ipv4) != "" && ipv4ExternalPort > 0 {
		v4Ep = fmt.Sprintf("%s:%d", strings.TrimSpace(ipv4), ipv4ExternalPort)
	}
	return v6Ep, v4Ep
}

func joinNonEmpty(sep string, parts ...string) string {
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, sep)
}

func patchEdgeConfLimits(path string, bandwidthMbps uint32, listenPort uint16) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := strings.Split(string(raw), "\n")
	out := make([]string, 0, len(lines)+2)
	seenBW := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "limits.bandwidth_mbps") {
			out = append(out, fmt.Sprintf("limits.bandwidth_mbps = %d", bandwidthMbps))
			seenBW = true
			continue
		}
		if listenPort > 0 && strings.HasPrefix(trimmed, "listen_endpoint") {
			out = append(out, fmt.Sprintf("listen_endpoint = [::]:%d", listenPort))
			continue
		}
		out = append(out, line)
	}
	if !seenBW {
		out = append(out, fmt.Sprintf("limits.bandwidth_mbps = %d", bandwidthMbps))
	}
	content := strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n"
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
