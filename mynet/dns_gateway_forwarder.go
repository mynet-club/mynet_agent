package mynet

// 网关 DNS 转发器（mynet:1953）：
//
// 与 PC 端 dnshook 共用同一套四级判定优先级与报文编解码/缓存/上游转发能力：
//   1. Block       → 拦截（返回 0.0.0.0 / NXDOMAIN）
//   2. ForceDirect → 强制直连（解析 A 记录 → 注入 nft @mynet_force_direct_dyn）
//   3. ForceProxy  → 强制代理（用干净上游解析 A 记录 → 注入 nft @mynet_force_proxy_dyn）
//   4. Smart       → 默认智能（正常解析返回，不注入任何强制集，交由 Layer 3 @mynet_proxy 基线裁决）
//
// 铁律：网关侧绝不写 /32 主机扎钉路由（零 pins.observe），全部流量分发归内核策略路由。

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

// GatewayDomainAction 网关 DNS 域名四级裁决动作。
type GatewayDomainAction string

const (
	GatewayDomainBlock       GatewayDomainAction = "block"
	GatewayDomainForceDirect GatewayDomainAction = "force_direct"
	GatewayDomainForceProxy  GatewayDomainAction = "force_proxy"
	GatewayDomainSmart       GatewayDomainAction = "smart"
)

// GatewayNFTSink 将动态解析出的 IPv4 注入指定 nftables 动态集合（@mynet_force_direct_dyn / @mynet_force_proxy_dyn）。
type GatewayNFTSink func(setName string, ips []string) error

// GatewayDNSServer 网关侧轻转发器（默认监听 127.0.0.1:1953）。
type GatewayDNSServer struct {
	mu               sync.RWMutex
	cfg              domain.GatewayDNSConfig
	directDomains    map[string]bool
	proxiedDomains   map[string]bool
	block            *dnsAdBlock
	directUpstreams  []string
	cleanUpstreams   []string
	unifiedUpstreams []string
	cache            *dnsRespCache
	forward          func(upstream string, query []byte, timeout time.Duration) ([]byte, error)
	nftSink          GatewayNFTSink
	viewResolver     func(netip.AddrPort) (GatewayDNSView, bool)
}

// NewGatewayDNSServer 构造网关 DNS 转发器。
func NewGatewayDNSServer(cfg domain.GatewayDNSConfig, rules *domain.ProxyDomainRules, block *dnsAdBlock) *GatewayDNSServer {
	s := &GatewayDNSServer{
		cache:   newDNSRespCache(),
		forward: forwardDNSQuery,
		nftSink: defaultGatewayNFTSink,
	}
	s.Update(cfg, rules, block)
	return s
}

// Update 热更新配置、域名规则与广告拦截名单（变更时清空应答缓存）。
func (s *GatewayDNSServer) Update(cfg domain.GatewayDNSConfig, rules *domain.ProxyDomainRules, block *dnsAdBlock) {
	cfg.Mode = cfg.EffectiveMode()
	cfg.ListenAddr = cfg.EffectiveListenAddr()
	cfg.UpstreamMode = cfg.EffectiveUpstreamMode()

	directSet := map[string]bool{}
	proxiedSet := map[string]bool{}
	if rules != nil {
		for _, d := range rules.EffectiveDirect() {
			if nd := normalizeDomainName(d); nd != "" {
				directSet[nd] = true
			}
		}
		for _, d := range rules.EffectiveProxied() {
			if nd := normalizeDomainName(d); nd != "" {
				proxiedSet[nd] = true
			}
		}
		for _, d := range rules.UpstreamClean {
			if nd := normalizeDomainName(d); nd != "" && !matchHookDomain(nd, directSet) {
				proxiedSet[nd] = true
			}
		}
	}

	directUps := append([]string{}, cfg.DirectUpstreams...)
	if len(directUps) == 0 {
		if rules != nil && len(rules.EffectiveDirectDNS()) > 0 {
			directUps = append(directUps, rules.EffectiveDirectDNS()...)
		} else {
			directUps = append(directUps, domain.DefaultDomesticDNS...)
		}
	}

	cleanUps := append([]string{}, cfg.CleanUpstreams...)
	if len(cleanUps) == 0 {
		if rules != nil {
			if rules.TunnelServer != "" {
				cleanUps = append(cleanUps, rules.TunnelServer)
			}
			if rules.ExitDNS != "" {
				cleanUps = append(cleanUps, rules.ExitDNS)
			}
		}
	}
	if len(cleanUps) == 0 {
		cleanUps = append(cleanUps, builtinCleanDNSList...)
	}

	unifiedUps := append([]string{}, cfg.UnifiedUpstreams...)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg = cfg
	s.directDomains = directSet
	s.proxiedDomains = proxiedSet
	s.block = block
	s.directUpstreams = directUps
	s.cleanUpstreams = cleanUps
	s.unifiedUpstreams = unifiedUps
	s.cache = newDNSRespCache()
}

// Classify 按统一四级优先级裁决域名：拦截 > 强制直连 > 强制代理 > 默认智能。
func (s *GatewayDNSServer) Classify(qname string) GatewayDomainAction {
	d := normalizeDomainName(qname)
	if d == "" {
		return GatewayDomainSmart
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.classifyLocked(d)
}

func (s *GatewayDNSServer) classifyLocked(d string) GatewayDomainAction {
	if s.block != nil && s.block.blocked(d) {
		return GatewayDomainBlock
	}
	if matchHookDomain(d, s.directDomains) {
		return GatewayDomainForceDirect
	}
	if matchHookDomain(d, s.proxiedDomains) {
		return GatewayDomainForceProxy
	}
	return GatewayDomainSmart
}

// UpstreamsFor 按用户选择的上游模式（smart / all）与域名动作返回上游列表。
func (s *GatewayDNSServer) UpstreamsFor(action GatewayDomainAction) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.upstreamsForLocked(action)
}

func (s *GatewayDNSServer) upstreamsForLocked(action GatewayDomainAction) []string {
	if s.cfg.UpstreamMode == domain.GatewayDNSUpstreamAll {
		if len(s.unifiedUpstreams) > 0 {
			return append([]string{}, s.unifiedUpstreams...)
		}
		if len(s.cleanUpstreams) > 0 {
			return append([]string{}, s.cleanUpstreams...)
		}
		return append([]string{}, s.directUpstreams...)
	}
	// smart 模式：强制代理走干净上游；强制直连与默认智能走国内/本地上游
	if action == GatewayDomainForceProxy {
		return append([]string{}, s.cleanUpstreams...)
	}
	return append([]string{}, s.directUpstreams...)
}

// Answer 处理单条 DNS 查询报文：
//   - 命中拦截（含 CNAME 别名拦截）→ 返回拦截应答
//   - 命中强制直连 / 强制代理且返回 A 记录 → 注入对应 nftables 动态集合
//   - 默认智能域名 → 直接回包，不污染任何强制集合
func (s *GatewayDNSServer) Answer(query []byte) []byte {
	return s.answerFrom(query, netip.AddrPort{})
}

func (s *GatewayDNSServer) answerFrom(query []byte, source netip.AddrPort) []byte {
	qname, err := parseDNSQuestion(query)
	if err != nil {
		return nil
	}
	d := normalizeDomainName(qname)

	s.mu.RLock()
	action := s.classifyLocked(d)
	block := s.block
	cache := s.cache
	upstreams := s.upstreamsForLocked(action)
	fwd := s.forward
	sink := s.nftSink
	resolve := s.viewResolver
	s.mu.RUnlock()

	if action == GatewayDomainBlock {
		return dnsBlockedAnswer(query)
	}

	key := dnsCacheKey(qname, queryType(query))
	if resolve != nil {
		// SG03 has no per-source nft sink. Never inject a view's answer globally.
		if !source.IsValid() || action != GatewayDomainSmart {
			return dnsFailure(query)
		}
		view, ok := resolve(source)
		if !ok || view.ID == "" || view.Upstream == "" {
			return dnsFailure(query)
		}
		upstreams = []string{view.Upstream}
		key = view.cacheKey(query)
	}
	answer := cache.get(key, binary.BigEndian.Uint16(query[:2]))
	cached := answer != nil

	if answer == nil {
		for _, up := range upstreams {
			ans, ferr := fwd(up, query, 4*time.Second)
			if ferr == nil && len(ans) >= 12 && ans[2]&0x80 != 0 &&
				binary.BigEndian.Uint16(ans[:2]) == binary.BigEndian.Uint16(query[:2]) {
				rcode := ans[3] & 15
				if rcode == 2 || rcode == 5 {
					continue
				}
				answer = ans
				break
			}
		}
	}
	if answer == nil {
		return dnsFailure(query)
	}
	s.mu.RLock()
	obsolete := cache != s.cache && (resolve != nil || s.viewResolver != nil)
	s.mu.RUnlock()
	if obsolete {
		return dnsFailure(query)
	}
	if block != nil && block.blockedAlias(answer) {
		return dnsBlockedAnswer(query)
	}

	ttl := limitDNSResponseTTL(answer, uint32(dnsCacheMaxTTL/time.Second))
	ips := extractDNSAnswerAIDs(answer)
	if len(ips) > 0 && sink != nil {
		switch action {
		case GatewayDomainForceDirect:
			if err := sink(ProxySetForceDirectDyn, ips); err != nil {
				hookLogf("gateway nft add %s (%s): %v", ProxySetForceDirectDyn, qname, err)
			}
		case GatewayDomainForceProxy:
			if err := sink(ProxySetForceProxyDyn, ips); err != nil {
				hookLogf("gateway nft add %s (%s): %v", ProxySetForceProxyDyn, qname, err)
			}
		}
	}

	if !cached && ttl > 0 && answer[3]&15 == 0 && answer[2]&2 == 0 {
		cache.put(key, answer, ttl)
	}
	return answer
}

// Serve 启动 UDP 监听（默认 127.0.0.1:1953），直到 ctx 取消。
func (s *GatewayDNSServer) Serve(ctx context.Context, listenAddr string) error {
	if listenAddr == "" {
		s.mu.RLock()
		listenAddr = s.cfg.EffectiveListenAddr()
		s.mu.RUnlock()
	}
	pc, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return fmt.Errorf("gateway dns listen %s: %w", listenAddr, err)
	}
	defer pc.Close()
	return s.servePacket(ctx, pc)
}

func (s *GatewayDNSServer) servePacket(ctx context.Context, pc net.PacketConn) error {
	go func() {
		<-ctx.Done()
		_ = pc.Close()
	}()

	var wg sync.WaitGroup
	defer wg.Wait()

	buf := make([]byte, 65535)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		q := append([]byte{}, buf[:n]...)
		wg.Add(1)
		go func() {
			defer wg.Done()
			var source netip.AddrPort
			if peer, ok := addr.(*net.UDPAddr); ok {
				source = peer.AddrPort()
				source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
			}
			if resp := s.answerFrom(q, source); len(resp) > 0 {
				_, _ = pc.WriteTo(resp, addr)
			}
		}()
	}
}

// defaultGatewayNFTSink 通过 nft -f - 增量注入元素到动态强制集（绝不 flush、绝不碰基线集）。
func defaultGatewayNFTSink(setName string, ips []string) error {
	batch := NftDynamicForceElements(setName, ips)
	if batch == "" {
		return nil
	}
	_, err := runProxyFirewall(false, []string{"nft", "-f", "-"}, batch)
	return err
}

// gatewayDNSSignature 计算当前网关 DNS 配置 + 域名规则 + 拦截名单的快照签名，
// 供热重载判断是否有实质变化（未变时不清空应答缓存）。
func gatewayDNSSignature(cfg domain.GatewayDNSConfig, rules *domain.ProxyDomainRules, blockSig string) string {
	rawCfg, _ := json.Marshal(cfg)
	rawRules, _ := json.Marshal(rules)
	return string(rawCfg) + "|" + string(rawRules) + "|" + blockSig
}

// RunGatewayDNSForwarder 前台运行网关 DNS 转发器（默认 127.0.0.1:1953），
// 支持周期性热重载与 SIGHUP 立即热重载（零中断更新上游/规则），收到 SIGINT/SIGTERM 优雅退出。
func RunGatewayDNSForwarder(ctx context.Context, listenOverride string, refreshInterval time.Duration) error {
	if version := os.Getenv("MYNET_SMART_DNS_GENERATION"); version != "" {
		st, e := os.Stat(smartPlanPath())
		if e != nil {
			return e
		}
		plan, e := ReadSmartDNSPlan()
		if e != nil {
			return e
		}
		if version != strconv.FormatUint(plan.Generation, 10) || listenOverride != plan.Listen {
			return fmt.Errorf("smart DNS generation mismatch")
		}
		return runSmartDNS(ctx, plan, st)
	}
	if refreshInterval <= 0 {
		refreshInterval = 10 * time.Second
	}
	loadSnapshot := func() (domain.GatewayDNSConfig, *domain.ProxyDomainRules, *dnsAdBlock, string, error) {
		cfg, err := LoadGatewayDNSConfig()
		if err != nil {
			return cfg, nil, nil, "", err
		}
		if listenOverride != "" {
			cfg.ListenAddr = listenOverride
		}
		var rules *domain.ProxyDomainRules
		if p := EffectiveProxyPolicy(); p != nil {
			rules = p.DomainRules
			if p.DNS != nil && p.DNS.Gateway != nil && len(cfg.DirectUpstreams) == 0 && len(cfg.CleanUpstreams) == 0 && len(cfg.UnifiedUpstreams) == 0 {
				if len(p.DNS.Gateway.DirectUpstreams) > 0 {
					cfg.DirectUpstreams = append([]string{}, p.DNS.Gateway.DirectUpstreams...)
				}
				if len(p.DNS.Gateway.CleanUpstreams) > 0 {
					cfg.CleanUpstreams = append([]string{}, p.DNS.Gateway.CleanUpstreams...)
				}
				if len(p.DNS.Gateway.UnifiedUpstreams) > 0 {
					cfg.UnifiedUpstreams = append([]string{}, p.DNS.Gateway.UnifiedUpstreams...)
				}
			}
		}
		block, blockSig, _ := loadDNSAdBlock()
		return cfg, rules, block, gatewayDNSSignature(cfg, rules, blockSig), nil
	}

	cfg, rules, block, lastSig, err := loadSnapshot()
	if err != nil {
		return err
	}
	if cfg.EffectiveMode() == domain.GatewayDNSPassthrough {
		hookLogf("gateway dns mode=passthrough，不启动转发器")
		return nil
	}

	srv := NewGatewayDNSServer(cfg, rules, block)
	listen := cfg.EffectiveListenAddr()
	hookLogf("gateway dns listening %s mode=%s upstream_mode=%s", listen, cfg.EffectiveMode(), cfg.EffectiveUpstreamMode())

	reloadCh := make(chan os.Signal, 1)
	signal.Notify(reloadCh, syscall.SIGHUP)
	defer signal.Stop(reloadCh)

	reloadOnce := func() {
		fCfg, fRules, fBlock, fSig, rerr := loadSnapshot()
		if rerr != nil {
			hookLogf("gateway dns reload skipped: %v", rerr)
			return
		}
		if fSig == lastSig {
			return
		}
		lastSig = fSig
		srv.Update(fCfg, fRules, fBlock)
		hookLogf("gateway dns hot-reloaded mode=%s upstream_mode=%s", fCfg.EffectiveMode(), fCfg.EffectiveUpstreamMode())
	}

	go func() {
		tick := time.NewTicker(refreshInterval)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-reloadCh:
				reloadOnce()
			case <-tick.C:
				reloadOnce()
			}
		}
	}()

	return srv.Serve(ctx, listen)
}
