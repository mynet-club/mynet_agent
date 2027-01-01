package mynet

// PC 加速出口探测（2026-10-28 用户裁定）：
//   - PC 按三个顺位探测，网关按层级与权重探测。
//   - 加速启用期间，每 2s 探测一次加速节点（出口）状况。
//
// 读取本地 gnb.map 和 WireGuard 握手记录。仅后台探测循环写入结果。

import (
	"context"
	"encoding/json"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/driver"
	"github.com/mynet-club/mynet_agent/shared/config"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// ExitProbeInterval 出口探测周期，与 GNB 快速心跳对齐。
const ExitProbeInterval = 2 * time.Second

// exitLastPingStale gnb lastping 超过该年龄视为不新鲜（探活窗口）。
// gnb 自身 ping 周期约数十秒；兼容旧版，放宽到 75s（与 domain.VPNPeer.IsActive 同窗）。
const exitLastPingStale = 75 * time.Second

// wgHandshakeFresh wg latest-handshake 有效窗口（与 parseWGDump 一致）。
const wgHandshakeFresh = 2 * time.Minute

// ExitProbeResult 一次到加速节点的探测结果（驱动探活，非主动 TCP）。
type ExitProbeResult struct {
	PCOrder    int  `json:"pc_order,omitempty"`
	Recovering bool `json:"recovering,omitempty"`
	// NodeID 出口节点 ID（与 ProxyExit.NodeID 同形）。
	NodeID string `json:"node_id,omitempty"`
	// Target 出口 overlay VIP（展示用，可空）。
	Target string `json:"target,omitempty"`
	// Driver gnb | wireguard | none
	Driver string `json:"driver"`
	// Method gnb_map | wg_show | none
	Method string `json:"method"`
	// Link gnb 链路词（direct/relay/local/offline/unknown）；wg 用 online/offline。
	Link string `json:"link,omitempty"`
	// Reachable 驱动探活判定：gnb lastping 新鲜且链路非 offline；wg handshake 有效。
	Reachable bool `json:"reachable"`
	// RTTMs gnb addr4_ping_latency_usec；wg 无此字段则为 0。
	RTTMs float64 `json:"rtt_ms"`
	// LastPing gnb 最近接收时间。零值 = 未知/从未 ping 通。
	LastPing time.Time `json:"last_ping,omitempty"`
	// LastHandshake wg latest-handshake。
	LastHandshake time.Time `json:"last_handshake,omitempty"`
	// AgeMs 距 lastping/last-handshake 的毫秒数（-1 = 无时间戳）。
	AgeMs int64  `json:"age_ms"`
	Error string `json:"error,omitempty"`
	// ConsecutiveFails 连续不可达次数。
	ConsecutiveFails int       `json:"consecutive_fails"`
	At               time.Time `json:"at"`
	Probed           int       `json:"probed"`
}

var (
	exitProbeMu     sync.RWMutex
	exitProbeLatest ExitProbeResult
	exitProbeCount  int
)

// 可注入，测试不打真 gnb_ctl / wg。
var (
	gnbExitPeerLinks = driver.GnbPeerLinks
	wgExitPeerLive   = probeWGPeerLive
)

func dnsHookExitProbeFile() string {
	return filepath.Join(varDir(), "proxy", "dns-hook-exit-probe.json")
}

// ProxyExitsJSON shares the CLI snapshot with mynetd without running the
// background probe loop, changing settings or writing a probe result.
func ProxyExitsJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"pc":      pcRuntimeForOS(runtime.GOOS),
		"summary": ProbeMultiExits(currentProbeExits(), time.Now()),
	})
}

func currentProbeExits() []domain.ProxyExit {
	pc := pcRuntimeForOS(runtime.GOOS)
	if p := EffectiveProxyPolicy(); p != nil && len(p.Exits) > 0 {
		return domain.RuntimeExits(p.Exits, pc)
	}
	if src, _, err := (&config.Store{}).ReadActiveSource(); err == nil {
		base := utils.PluginsConfDir(src)
		if cfg, err := loadPluginAt(base, domain.PluginNameProxy); err == nil {
			if pp, err := domain.DecodePluginProxy(cfg); err == nil {
				return domain.RuntimeExits(pp.EffectiveExits(), pc)
			}
		}
	}
	return nil
}

func currentExitProbe() (string, string) {
	if exits := currentProbeExits(); len(exits) > 0 {
		return exits[0].NodeID, exits[0].Via
	}
	return "", ""
}

// probeExitOnce 用驱动探活加速节点。无出口返回 Method=none。
func probeExitOnce(nodeID, via string, now time.Time) ExitProbeResult {
	res := ExitProbeResult{
		NodeID: nodeID,
		Target: via,
		Driver: "none",
		Method: "none",
		AgeMs:  -1,
		At:     now.UTC(),
	}
	if nodeID == "" && via == "" {
		res.Error = "no exit target"
		return res
	}
	id, ok := parseExitNodeID(nodeID)
	if !ok {
		res.Error = "invalid exit node_id"
		return res
	}
	// gnb 优先：PC 加速主路径是 gnb P2；wg 用 handshake。
	return probePeerSnapshot(id, via, now, gnbExitPeerLinks(gnbProbeMapDir()))
}
func probePeerSnapshot(id int64, via string, now time.Time, links map[int64]driver.PeerLink) ExitProbeResult {
	if link, found := probeGnbExit(id, via, now, links); found {
		return link
	}
	if hs, found := probeWgExit(id, via, now); found {
		return hs
	}
	res := ExitProbeResult{NodeID: formatNodeID(id), Target: via, Driver: "none", Method: "none", AgeMs: -1, At: now.UTC(), Error: "driver peer not found"}
	return res
}

// probeGnbExit 读 gnb.map（gnb_ctl -s）取 lastping + 时延。found=false 表示无 gnb 表。
func probeGnbExit(id int64, via string, now time.Time, links map[int64]driver.PeerLink) (ExitProbeResult, bool) {
	res := ExitProbeResult{
		NodeID: formatNodeID(id),
		Target: via,
		Driver: "gnb",
		Method: "gnb_map",
		AgeMs:  -1,
		At:     now.UTC(),
	}

	if links == nil {
		return res, false
	}
	// 优先精确 nodeID；否则按 overlay VIP 认。
	pl, ok := links[id]
	if ok {
		// keep
	} else if via != "" {
		for _, p := range links {
			if p.Overlay == via {
				pl, ok = p, true
				break
			}
		}
		if ok {
			// 命中 overlay 时以表内真实 nodeID 为准（配置里的 id 可能是另一套编号）
			res.NodeID = formatNodeID(pl.NodeID)
		}
	}
	if !ok {
		res.Error = "driver peer not found"
		return res, true // 有 gnb 表但没这个出口
	}
	if res.Target == "" && strings.TrimSpace(pl.Overlay) != "" {
		res.Target = strings.TrimSpace(pl.Overlay)
	}
	res.Recovering = pl.ProxyRecovering
	res.Link = pl.Link
	res.RTTMs = pl.LatencyMs
	if !pl.LastPing.IsZero() {
		res.LastPing = pl.LastPing.UTC()
		res.AgeMs = now.Sub(pl.LastPing).Milliseconds()
	}
	if pl.ProxyIngressOpen != nil && !*pl.ProxyIngressOpen {
		res.Error = "ingress closed"
		return res, true
	}
	if pl.ProxyStale {
		res.Error = "proxy heartbeat timeout"
		return res, true
	}
	res.Reachable = gnbExitReachable(pl, now)
	if !res.Reachable {
		if pl.Link == "offline" || pl.Link == "unknown" {
			res.Error = "link " + pl.Link
		} else if res.AgeMs < 0 {
			res.Error = "no lastping"
		} else {
			res.Error = "lastping stale"
		}
	}
	return res, true
}

func gnbExitReachable(pl driver.PeerLink, now time.Time) bool {
	switch pl.Link {
	case "direct", "relay", "local":
	default:
		return false
	}
	if pl.LastPing.IsZero() {
		return false
	}
	if pl.Link == "direct" {
		return now.Sub(pl.LastPing) <= 60*time.Second
	}
	return now.Sub(pl.LastPing) <= exitLastPingStale
}

// probeWgExit wg latest-handshake。found=false 表示不是 wg / 无该 peer。
func probeWgExit(id int64, via string, now time.Time) (ExitProbeResult, bool) {
	res := ExitProbeResult{
		NodeID: formatNodeID(id),
		Target: via,
		Driver: "wireguard",
		Method: "wg_show",
		AgeMs:  -1,
		At:     now.UTC(),
	}
	live, ok := wgExitPeerLive(id)
	if !ok {
		return res, false
	}
	res.LastHandshake = live.LastHandshake.UTC()
	if !live.LastHandshake.IsZero() {
		res.AgeMs = now.Sub(live.LastHandshake).Milliseconds()
	}
	res.Reachable = live.Online
	res.Link = "offline"
	if live.Online {
		res.Link = "online"
	}
	if !res.Reachable {
		res.Error = "no recent handshake"
	}
	return res, true
}

type wgPeerLive struct {
	Online        bool
	LastHandshake time.Time
}

// probeWGPeerLive 读原生 WireGuard 接口 里该节点的 handshake。ok=false = 找不到接口/peer。
func probeWGPeerLive(nodeID int64) (wgPeerLive, bool) {
	// 与 factory.DetectDriver 同思路：先 wg，再认不到就不算 wg。
	d := driver.NewWireGuardDriver("wg0", 0)
	peers, err := d.GetAllPeers()
	if err != nil {
		return wgPeerLive{}, false
	}
	for _, p := range peers {
		if p.NodeID != nodeID && p.PeerID != nodeID {
			continue
		}
		return wgPeerLive{Online: p.IsOnline(), LastHandshake: p.LastHandshake}, true
	}
	return wgPeerLive{}, false
}

// gnbProbeMapDir 与 node_status 同口径：优先运行投影里的 gnb.map，否则 conf。
func gnbProbeMapDir() string {
	conf := gnbConfDir()
	if dir := utils.MobileMapDir(conf); dir != "" {
		return dir
	}
	if run, err := utils.ActiveRunProjectionPath(); err == nil && run != "" {
		if _, serr := os.Stat(filepath.Join(run, "gnb.map")); serr == nil {
			return run
		}
	}
	return conf
}

func parseExitNodeID(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n == 0 {
		return 0, false
	}
	return n, true
}

func formatNodeID(n int64) string {
	return strconv.FormatInt(n, 10)
}

// recordExitProbe 更新进程内状态并落盘。失败探测累计 consecutive_fails。
func recordExitProbe(res ExitProbeResult) ExitProbeResult {
	if res.At.IsZero() {
		res.At = time.Now().UTC()
	}
	exitProbeMu.Lock()
	prev := exitProbeLatest
	exitProbeCount++
	res.Probed = exitProbeCount
	if res.Reachable {
		res.ConsecutiveFails = 0
	} else if prev.NodeID == res.NodeID && !prev.At.IsZero() {
		res.ConsecutiveFails = prev.ConsecutiveFails + 1
	} else {
		res.ConsecutiveFails = 1
	}
	exitProbeLatest = res
	exitProbeMu.Unlock()
	// Publish transitions immediately. Avoid rewriting the status file every
	// two seconds for stable paths on flash-backed gateways.
	if prev.NodeID != res.NodeID || prev.Reachable != res.Reachable || prev.Link != res.Link ||
		prev.PCOrder != res.PCOrder || prev.Error != res.Error || prev.Recovering != res.Recovering || res.Probed%7 == 0 || prev.At.IsZero() {
		saveExitProbeResult(res)
	}
	return res
}

func saveExitProbeResult(res ExitProbeResult) {
	path := dnsHookExitProbeFile()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		hookLogf("exit-probe mkdir: %v", err)
		return
	}
	b, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		hookLogf("exit-probe write: %v", err)
		return
	}
	_ = os.Rename(tmp, path)
}

// LoadExitProbeResult 读最近一次出口探测（status / API 跨进程）。
func LoadExitProbeResult() (ExitProbeResult, bool) {
	exitProbeMu.RLock()
	inMem := exitProbeLatest
	exitProbeMu.RUnlock()
	if !inMem.At.IsZero() {
		return inMem, true
	}
	b, err := os.ReadFile(dnsHookExitProbeFile())
	if err != nil {
		return ExitProbeResult{}, false
	}
	var res ExitProbeResult
	if err := json.Unmarshal(b, &res); err != nil {
		return ExitProbeResult{}, false
	}
	return res, true
}

const (
	exitFallbackSuccessTTL = 15 * time.Second
	exitFallbackMinBackoff = 15 * time.Second
	exitFallbackMaxBackoff = 60 * time.Second
	exitFallbackTimeout    = 800 * time.Millisecond
)

type exitFallbackEntry struct {
	target    string
	until     time.Time
	backoff   time.Duration
	reachable bool
	rttMs     float64
}

var (
	exitFallbackMu    sync.Mutex
	exitFallbackCache = map[string]exitFallbackEntry{}
	// exitFallbackProbe 单包短超时兜底探测，仅在 gnb.map 快路径判定全员不可达时按冷却窗口调用。
	exitFallbackProbe = defaultExitFallbackPing
)

func resetExitFallbackCache() {
	exitFallbackMu.Lock()
	exitFallbackCache = map[string]exitFallbackEntry{}
	exitFallbackMu.Unlock()
}

func clearExitFallbackNode(nodeID string) {
	if nodeID == "" {
		return
	}
	exitFallbackMu.Lock()
	delete(exitFallbackCache, nodeID)
	exitFallbackMu.Unlock()
}

func probeExitFallbackCached(nodeID, target string, now time.Time) (bool, float64) {
	target = strings.TrimSpace(target)
	if net.ParseIP(target) == nil {
		return false, 0
	}
	key := strings.TrimSpace(nodeID)
	if key == "" {
		key = target
	}
	exitFallbackMu.Lock()
	cached, ok := exitFallbackCache[key]
	if ok && cached.target == target && now.Before(cached.until) {
		exitFallbackMu.Unlock()
		return cached.reachable, cached.rttMs
	}
	backoff := cached.backoff
	if backoff < exitFallbackMinBackoff {
		backoff = exitFallbackMinBackoff
	}
	probeFn := exitFallbackProbe
	exitFallbackMu.Unlock()

	if probeFn == nil {
		return false, 0
	}
	okPing, rttMs := probeFn(target, exitFallbackTimeout)

	next := exitFallbackEntry{
		target:    target,
		reachable: okPing,
		rttMs:     rttMs,
	}
	if okPing {
		next.until = now.Add(exitFallbackSuccessTTL)
		next.backoff = exitFallbackMinBackoff
	} else {
		next.until = now.Add(backoff)
		next.backoff = min(backoff*2, exitFallbackMaxBackoff)
	}
	exitFallbackMu.Lock()
	exitFallbackCache[key] = next
	exitFallbackMu.Unlock()
	return okPing, rttMs
}

func defaultExitFallbackPing(ip string, timeout time.Duration) (bool, float64) {
	if net.ParseIP(ip) == nil {
		return false, 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout+300*time.Millisecond)
	defer cancel()
	var cmd *exec.Cmd
	ms := max(int(timeout.Milliseconds()), 200)
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.CommandContext(ctx, "/sbin/ping", "-n", "-c", "1", "-W", strconv.Itoa(ms), ip)
	case "windows":
		cmd = exec.CommandContext(ctx, "ping", "-n", "1", "-w", strconv.Itoa(ms), ip)
	default:
		sec := max((ms+999)/1000, 1)
		cmd = exec.CommandContext(ctx, "ping", "-n", "-c", "1", "-W", strconv.Itoa(sec), ip)
	}
	start := time.Now()
	if err := cmd.Run(); err != nil {
		return false, 0
	}
	return true, math.Round(float64(time.Since(start).Microseconds())/100) / 10
}

// resetExitProbeMemory 仅测试用：清空进程内探测缓存。
func resetExitProbeMemory() {
	exitProbeMu.Lock()
	exitProbeLatest = ExitProbeResult{}
	exitProbeCount = 0
	exitProbeMu.Unlock()
	resetExitFallbackCache()
}

// ClearExitProbeResult 停用加速时清空，避免展示过期可达。
func ClearExitProbeResult() {
	resetExitProbeMemory()
	_ = os.Remove(dnsHookExitProbeFile())
}

// startExitProbeLoop 在 dns-hook worker 内启动 2s 出口探测。done 关闭后退出。
func startExitProbeLoop(done <-chan struct{}) {
	go func() {
		runExitProbeTick()
		t := time.NewTicker(ExitProbeInterval)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				runExitProbeTick()
			}
		}
	}()
}

func runExitProbeTick() {
	sum := ProbeMultiExits(currentProbeExits(), time.Now())
	if len(sum.Entries) == 0 {
		ClearExitProbeResult()
		return
	}
	res := recordExitProbe(sum.currentProbe(pcRuntimeForOS(runtime.GOOS)))
	if !res.Reachable && (res.ConsecutiveFails == 1 || res.ConsecutiveFails%7 == 0) {
		hookLogf("exit-probe node=%s via=%s unreachable: %s", res.NodeID, res.Target, res.Error)
	}
}

func (sum MultiExitProbeSummary) currentProbe(pc bool) ExitProbeResult {
	if len(sum.Entries) == 0 {
		return ExitProbeResult{}
	}
	res := sum.Entries[0].ExitProbeResult
	for _, entry := range sum.Entries {
		if entry.ActiveTier {
			res = entry.ExitProbeResult
			if pc && res.Reachable {
				res.PCOrder = entry.Order
			}
			break
		}
	}
	return res
}

// FormatExitProbeStatus 状态输出一行，供 parseDesktopHookStatus 解析。
// monitoring=探测循环是否在监（有探测结果 = 在监；未启用/隧道未起/已清 = 不监），
// 托盘与 GUI 靠它区分「未监测」和「可达/不可达」。
func FormatExitProbeStatus(res ExitProbeResult, ok bool) string {
	if !ok || (res.NodeID == "" && res.Target == "") {
		return "exit_probe: node= target= driver=none method=none monitoring=false reachable=false rtt_ms=0 age_ms=-1 fails=0"
	}
	age := res.AgeMs
	return "exit_probe: node=" + res.NodeID +
		" target=" + res.Target +
		" driver=" + res.Driver +
		" method=" + res.Method +
		" link=" + res.Link +
		" pc_order=" + strconv.Itoa(res.PCOrder) +
		" monitoring=true" +
		" recovering=" + strconv.FormatBool(res.Recovering) +
		" reachable=" + strconv.FormatBool(res.Reachable) +
		" rtt_ms=" + strconv.FormatFloat(res.RTTMs, 'f', 1, 64) +
		" age_ms=" + strconv.FormatInt(age, 10) +
		" fails=" + strconv.Itoa(res.ConsecutiveFails)
}

// MultiExitProbeEntry 多出口单节点健康与权重视图（对齐 gnb_proxy.c 的 order 升序降层 + 同层 weight 加权语义）。
type MultiExitProbeEntry struct {
	ExitProbeResult
	Weight               int     `json:"weight"`
	Order                int     `json:"order"`
	Enabled              bool    `json:"enabled"`
	ActiveTier           bool    `json:"active_tier"`
	EffectiveWeightShare float64 `json:"effective_weight_share"`
}

// MultiExitProbeSummary 多出口探测聚合视图，用于 GW/专家态诊断与稳定性验证。
type MultiExitProbeSummary struct {
	At              time.Time             `json:"at"`
	ActiveOrder     int                   `json:"active_order"`
	HasActiveExit   bool                  `json:"has_active_exit"`
	TotalConfigured int                   `json:"total_configured"`
	TotalReachable  int                   `json:"total_reachable"`
	Entries         []MultiExitProbeEntry `json:"entries"`
}

// ProbeMultiExits 探测所有已配置出口，并按 gnb_proxy.c 同口径计算当前生效层级与有效权重占比。
func ProbeMultiExits(exits []domain.ProxyExit, now time.Time) MultiExitProbeSummary {
	if now.IsZero() {
		now = time.Now()
	}
	summary := MultiExitProbeSummary{
		At:              now.UTC(),
		ActiveOrder:     -1,
		TotalConfigured: len(exits),
		Entries:         make([]MultiExitProbeEntry, 0, len(exits)),
	}
	var links map[int64]driver.PeerLink
	if len(exits) > 0 {
		links = gnbExitPeerLinks(gnbProbeMapDir())
	}
	for _, e := range exits {
		w := e.Weight
		if w <= 0 {
			w = 10
		}
		if w > 10000 {
			w = 10000
		}
		order := e.Order
		if order < 0 {
			order = 0
		}
		entry := MultiExitProbeEntry{
			Weight:  w,
			Order:   order,
			Enabled: e.Enabled,
		}
		if e.Enabled {
			if id, ok := parseExitNodeID(e.NodeID); ok {
				entry.ExitProbeResult = probePeerSnapshot(id, strings.TrimSpace(e.Via), now, links)
			} else {
				entry.ExitProbeResult = probeExitOnce(e.NodeID, e.Via, now)
			}
			if entry.Reachable {
				summary.TotalReachable++
				if !summary.HasActiveExit || order < summary.ActiveOrder {
					summary.HasActiveExit = true
					summary.ActiveOrder = order
				}
			}
		} else {
			entry.ExitProbeResult = ExitProbeResult{
				NodeID: strings.TrimSpace(e.NodeID),
				Target: strings.TrimSpace(e.Via),
				Driver: "none",
				Method: "none",
				AgeMs:  -1,
				Error:  "disabled",
				At:     now.UTC(),
			}
		}
		summary.Entries = append(summary.Entries, entry)
	}
	// Fast Path：只要 gnb.map 已有至少 1 个可达出口，直接走 0 开销快路径并清空对应退避缓存。
	if summary.HasActiveExit {
		for _, e := range summary.Entries {
			if e.Reachable {
				clearExitFallbackNode(e.NodeID)
			}
		}
	} else {
		// Slow Path：仅当所有已启用出口在 gnb.map 均被判不可达（即将陷入全员死锁）时，
		// 按节点冷却窗口做单包短超时兜底探测（尊重明确的 ingress closed）。
		for i := range summary.Entries {
			e := &summary.Entries[i]
			if !e.Enabled || e.Reachable || e.Error == "ingress closed" {
				continue
			}
			target := strings.TrimSpace(e.Target)
			if target == "" {
				continue
			}
			if okPing, rttMs := probeExitFallbackCached(e.NodeID, target, now); okPing {
				e.Reachable = true
				e.Method = "gnb_map+ping"
				if rttMs > 0 {
					e.RTTMs = rttMs
				}
				e.Error = ""
				summary.TotalReachable++
				if !summary.HasActiveExit || e.Order < summary.ActiveOrder {
					summary.HasActiveExit = true
					summary.ActiveOrder = e.Order
				}
			}
		}
	}
	if !summary.HasActiveExit {
		return summary
	}
	stableOrder := -1
	for _, e := range summary.Entries {
		if e.Reachable && !e.Recovering && (stableOrder < 0 || e.Order < stableOrder) {
			stableOrder = e.Order
		}
	}
	if stableOrder >= 0 {
		summary.ActiveOrder = stableOrder
	}
	totalActiveWeight := 0
	for i := range summary.Entries {
		e := &summary.Entries[i]
		if e.Enabled && e.Reachable && e.Order == summary.ActiveOrder && (stableOrder < 0 || !e.Recovering) {
			e.ActiveTier = true
			totalActiveWeight += e.Weight
		}
	}
	if totalActiveWeight > 0 {
		for i := range summary.Entries {
			e := &summary.Entries[i]
			if e.ActiveTier {
				e.EffectiveWeightShare = float64(e.Weight) / float64(totalActiveWeight)
			}
		}
	}
	return summary
}
