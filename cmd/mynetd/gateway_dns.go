package main

// gatewayDNSManager 托管网关侧 `mynet dns gateway serve` 轻转发器子进程（127.0.0.1:1953）。
//
// 职责边界（B2）：
//   - mynetd 不 import mynet 包，仅通过拉起与监护 `mynet dns gateway serve` 子进程完成托管；
//   - 只在 Linux 网关运行。智能网关有独立版本化方案，普通模式沿用原客户端接管条件。
//   - 配置/规则变更但监听地址未变时发送 SIGHUP 零中断热重载；监听地址变更时重启；
//   - 子进程异常退出时按退避间隔（1s → 2s → 5s）自动拉起。

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/logger"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

type gatewayDNSDesired struct {
	version    uint64
	want       bool
	listenAddr string
	reason     string
}

type gatewayDNSProcess interface {
	Reload() error
	Stop() error
	Done() <-chan struct{}
}

type execGatewayDNSProcess struct {
	cmd  *exec.Cmd
	done chan struct{}
}

func startExecGatewayDNSProcess(listenAddr string) (gatewayDNSProcess, error) {
	return startVersionedGatewayDNS(listenAddr, 0)
}
func startVersionedGatewayDNS(listenAddr string, version uint64) (gatewayDNSProcess, error) {
	argv := []string{"dns", "gateway", "serve", "--listen", listenAddr}
	cmd := exec.Command(mynetBin(), argv...)
	if version != 0 {
		cmd.Env = append(os.Environ(), "MYNET_SMART_DNS_GENERATION="+strconv.FormatUint(version, 10))
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &execGatewayDNSProcess{
		cmd:  cmd,
		done: make(chan struct{}),
	}
	go func() {
		_ = cmd.Wait()
		close(p.done)
	}()
	return p, nil
}

func (p *execGatewayDNSProcess) Reload() error {
	if p.cmd == nil || p.cmd.Process == nil {
		return nil
	}
	return p.cmd.Process.Signal(syscall.SIGHUP)
}

func (p *execGatewayDNSProcess) Stop() error {
	if p.cmd == nil || p.cmd.Process == nil {
		return nil
	}
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.done:
		return nil
	case <-time.After(3 * time.Second):
		_ = p.cmd.Process.Kill()
		<-p.done
		return nil
	}
}

func (p *execGatewayDNSProcess) Done() <-chan struct{} {
	return p.done
}

type gatewayDNSManager struct {
	smart     *gatewayDNSManager
	version   uint64
	ctx       context.Context
	triggerCh chan struct{}

	mu         sync.Mutex
	stopped    bool
	proc       gatewayDNSProcess
	listenAddr string
	backoff    time.Duration

	// 依赖注入点（单测覆盖用）
	isGateway          func() bool
	loadIntent         func(string) (*domain.ProxyIntentState, error)
	loadDesired        func() gatewayDNSDesired
	startProc          func(listenAddr string) (gatewayDNSProcess, error)
	startVersionedProc func(listenAddr string, version uint64) (gatewayDNSProcess, error)
	reconcilePeriod    time.Duration
}

func newGatewayDNSManager(ctx context.Context) *gatewayDNSManager {
	m := &gatewayDNSManager{
		ctx:                ctx,
		triggerCh:          make(chan struct{}, 1),
		startProc:          startExecGatewayDNSProcess,
		startVersionedProc: startVersionedGatewayDNS,
		reconcilePeriod:    15 * time.Second,
	}
	m.isGateway = defaultIsGatewayMode
	m.loadDesired = m.defaultLoadDesired
	return m
}

func defaultIsGatewayMode() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	stdout, _, err := execMynetStd([]string{"config", "form", "--json"})
	if err != nil || strings.TrimSpace(stdout) == "" {
		return false
	}
	var form map[string]any
	if err := json.Unmarshal([]byte(stdout), &form); err != nil {
		return false
	}
	mode, _ := form["mode"].(string)
	return mode == "gw"
}

func loadLocalGatewayDNSConfig(policy *domain.ProxyPolicy) domain.GatewayDNSConfig {
	var cfg domain.GatewayDNSConfig
	if dir := utils.LocalConfDir(); strings.TrimSpace(dir) != "" {
		path := filepath.Join(dir, "gateway_dns.json")
		if raw, err := os.ReadFile(path); err == nil && len(raw) > 0 {
			var parsed domain.GatewayDNSConfig
			if jerr := json.Unmarshal(raw, &parsed); jerr == nil {
				cfg = parsed
				cfg.Mode = cfg.EffectiveMode()
				cfg.ListenAddr = cfg.EffectiveListenAddr()
				cfg.UpstreamMode = cfg.EffectiveUpstreamMode()
				return cfg
			}
		}
	}
	if policy != nil && policy.DNS != nil && policy.DNS.Gateway != nil {
		cfg = *policy.DNS.Gateway
	}
	cfg.Mode = cfg.EffectiveMode()
	cfg.ListenAddr = cfg.EffectiveListenAddr()
	cfg.UpstreamMode = cfg.EffectiveUpstreamMode()
	return cfg
}

func (m *gatewayDNSManager) smartDesired() gatewayDNSDesired {
	raw, readErr := os.ReadFile(filepath.Join(utils.LocalConfDir(), "smart_dns.json"))
	if readErr == nil {
		var plan struct {
			Generation uint64 `json:"generation"`
			Listen     string `json:"listen"`
		}
		if len(raw) > 2<<20 || json.Unmarshal(raw, &plan) != nil || plan.Generation == 0 || plan.Listen == "" {
			return gatewayDNSDesired{reason: "smart_dns_invalid"}
		}
		if m.isGateway == nil || !m.isGateway() {
			return gatewayDNSDesired{reason: "not_gateway"}
		}
		return gatewayDNSDesired{want: true, listenAddr: plan.Listen, reason: "smart_dns", version: plan.Generation}
	}
	if !os.IsNotExist(readErr) {
		return gatewayDNSDesired{reason: "smart_dns_unreadable"}
	}
	return gatewayDNSDesired{reason: "smart_dns_absent"}
}

func (m *gatewayDNSManager) defaultLoadDesired() gatewayDNSDesired {
	if m.loadIntent == nil {
		return gatewayDNSDesired{reason: "no_proxy_store"}
	}
	st, err := m.loadIntent(utils.LocalConfDir())
	if err != nil || st == nil {
		return gatewayDNSDesired{want: false, reason: "no_proxy_intent"}
	}
	eff := st.Effective()
	if eff == nil || !eff.Policy.IsClientLike() {
		return gatewayDNSDesired{want: false, reason: "proxy_not_client_like"}
	}
	cfg := loadLocalGatewayDNSConfig(&eff.Policy)
	if cfg.EffectiveMode() != domain.GatewayDNSTakeover {
		return gatewayDNSDesired{want: false, reason: "mode_passthrough"}
	}
	if m.isGateway == nil || !m.isGateway() {
		return gatewayDNSDesired{want: false, reason: "not_gateway"}
	}
	return gatewayDNSDesired{
		want:       true,
		listenAddr: cfg.EffectiveListenAddr(),
		reason:     "takeover_active",
	}
}

// TriggerReconcile 非阻塞触发一次后台状态协调（配置/开关变更时由 localapi 调用）。
func (m *gatewayDNSManager) TriggerReconcile() {
	select {
	case m.triggerCh <- struct{}{}:
	default:
	}
	m.mu.Lock()
	child := m.smart
	m.mu.Unlock()
	if child != nil {
		child.TriggerReconcile()
	}
}

// Reconcile 按当前期望状态同步子进程（启动 / SIGHUP 热重载 / 换端口重启 / 停止）。
func (m *gatewayDNSManager) Reconcile() {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	// 先清理已自然退出的旧句柄
	if m.proc != nil {
		select {
		case <-m.proc.Done():
			m.proc = nil
			m.listenAddr = ""
			m.version = 0
		default:
		}
	}
	curProc := m.proc
	curListen := m.listenAddr
	curVersion := m.version
	m.mu.Unlock()

	desired := m.loadDesired()

	if !desired.want {
		if curProc != nil {
			logger.Info("停止网关 DNS 转发器", "listen", curListen, "reason", desired.reason)
			m.mu.Lock()
			if m.proc == curProc {
				m.proc = nil
				m.listenAddr = ""
				m.version = 0
				m.backoff = 0
			}
			m.mu.Unlock()
			_ = curProc.Stop()
		}
		return
	}

	if curProc != nil && curListen == desired.listenAddr && (curVersion == desired.version || curVersion != 0 && desired.version != 0) {
		if err := curProc.Reload(); err != nil {
			logger.Warn("网关 DNS 转发器热重载信号失败", "listen", curListen, "err", err)
			if curVersion == desired.version {
				return
			}
		} else {
			m.mu.Lock()
			if m.proc == curProc {
				m.version = desired.version
			}
			m.mu.Unlock()
			return
		}
	}

	// 监听地址变化、切换服务类型或热加载失败：先摘除当前句柄再停旧实例，避免 watchProcess 误判为意外退出
	if curProc != nil {
		logger.Info("网关 DNS 转发器配置变更，准备重启", "old_listen", curListen, "new_listen", desired.listenAddr, "old_version", curVersion, "new_version", desired.version)
		m.mu.Lock()
		if m.proc == curProc {
			m.proc = nil
			m.listenAddr = ""
			m.version = 0
		}
		m.mu.Unlock()
		_ = curProc.Stop()
	}

	var proc gatewayDNSProcess
	var err error
	if desired.version != 0 {
		starter := m.startVersionedProc
		if starter == nil {
			starter = startVersionedGatewayDNS
		}
		proc, err = starter(desired.listenAddr, desired.version)
	} else {
		proc, err = m.startProc(desired.listenAddr)
	}
	if err != nil {
		logger.Warn("启动网关 DNS 转发器失败", "listen", desired.listenAddr, "err", err)
		m.scheduleBackoffRetry()
		return
	}

	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		_ = proc.Stop()
		return
	}
	m.proc = proc
	m.listenAddr = desired.listenAddr
	m.version = desired.version
	m.backoff = 0
	m.mu.Unlock()

	logger.Info("网关 DNS 转发器已启动", "listen", desired.listenAddr)

	// 监护子进程意外退出：退避后重新协调
	go m.watchProcess(proc, desired.listenAddr)
}

func (m *gatewayDNSManager) watchProcess(proc gatewayDNSProcess, listenAddr string) {
	select {
	case <-proc.Done():
	case <-m.ctx.Done():
		return
	}
	m.mu.Lock()
	wasCurrent := m.proc == proc
	stopped := m.stopped
	if wasCurrent {
		m.proc = nil
		m.listenAddr = ""
		m.version = 0
	}
	m.mu.Unlock()
	if wasCurrent && !stopped {
		logger.Warn("网关 DNS 转发器意外退出，将按退避策略重拉", "listen", listenAddr)
		m.scheduleBackoffRetry()
	}
}

func (m *gatewayDNSManager) scheduleBackoffRetry() {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	if m.backoff <= 0 {
		m.backoff = time.Second
	} else {
		m.backoff *= 2
		if m.backoff > 5*time.Second {
			m.backoff = 5 * time.Second
		}
	}
	delay := m.backoff
	m.mu.Unlock()

	go func() {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
			m.TriggerReconcile()
		case <-m.ctx.Done():
		}
	}()
}

// Run 后台循环：启动即协调，随后响应即时触发或周期巡检。
func (m *gatewayDNSManager) Run(ctx context.Context) {
	// The legacy listener may still be dnsmasq's only upstream. Never take
	// it down to start, replace or roll back a per-source projection.
	if runtime.GOOS == "linux" && m.loadIntent != nil {
		child := newGatewayDNSManager(ctx)
		child.isGateway = m.isGateway
		child.loadDesired = child.smartDesired
		child.startVersionedProc = m.startVersionedProc
		m.mu.Lock()
		if m.stopped {
			m.mu.Unlock()
			return
		}
		m.smart = child
		m.mu.Unlock()
		go child.supervise(ctx, true)
	}
	m.supervise(ctx, false)
}

func (m *gatewayDNSManager) supervise(ctx context.Context, watch bool) {

	period := m.reconcilePeriod
	if period <= 0 {
		period = 15 * time.Second
	}
	var smartPath string
	var snapshot os.FileInfo
	var changed <-chan time.Time
	if watch {
		smartPath = filepath.Join(utils.LocalConfDir(), "smart_dns.json")
		snapshot, _ = os.Stat(smartPath)
		changes := time.NewTicker(time.Second)
		defer changes.Stop()
		changed = changes.C
	}
	m.Reconcile()
	tick := time.NewTicker(period)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			m.Stop()
			return
		case <-changed:
			current, _ := os.Stat(smartPath)
			if (snapshot == nil) != (current == nil) || (snapshot != nil && current != nil && (!os.SameFile(snapshot, current) || !snapshot.ModTime().Equal(current.ModTime()) || snapshot.Size() != current.Size())) {
				snapshot = current
				m.Reconcile()
			}
		case <-m.triggerCh:
			m.Reconcile()
		case <-tick.C:
			m.Reconcile()
		}
	}
}

// Stop 优雅停止托管中的网关 DNS 转发器子进程。
func (m *gatewayDNSManager) Stop() {
	m.mu.Lock()
	m.stopped = true
	child := m.smart
	proc := m.proc
	m.proc = nil
	m.listenAddr = ""
	m.version = 0
	m.mu.Unlock()
	if child != nil {
		child.Stop()
	}
	if proc != nil {
		_ = proc.Stop()
	}
}
