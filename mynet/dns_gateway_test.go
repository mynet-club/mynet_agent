package mynet

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

// buildTestDNSAnswerA 构造带单条/多条 A 记录的最小 DNS 应答报文（供离线单测用）。
func buildTestDNSAnswerA(query []byte, ips []string, ttl uint32) []byte {
	resp := append([]byte{}, query...)
	if len(resp) < 12 {
		return nil
	}
	resp[2] = 0x81 // QR=1, RD=1
	resp[3] = 0x80 // RA=1, NOERROR
	binary.BigEndian.PutUint16(resp[6:8], uint16(len(ips)))
	for _, raw := range ips {
		ip := net.ParseIP(raw).To4()
		if ip == nil {
			continue
		}
		resp = append(resp,
			0xc0, 0x0c, // NAME pointer → offset 12
			0x00, 0x01, // TYPE A
			0x00, 0x01, // CLASS IN
		)
		ttlBytes := make([]byte, 4)
		binary.BigEndian.PutUint32(ttlBytes, ttl)
		resp = append(resp, ttlBytes...)
		resp = append(resp, 0x00, 0x04) // RDLENGTH 4
		resp = append(resp, ip...)
	}
	return resp
}

func TestGatewayDNSConfigValidateAndPersist(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())

	// 1. 允许本机 SmartDNS 127.0.0.1:6553（含 # 写法自动归一化）及 DoH URL
	cfg := domain.GatewayDNSConfig{
		Mode:             domain.GatewayDNSTakeover,
		ListenAddr:       domain.GatewayDNSListenDefault,
		UpstreamMode:     domain.GatewayDNSUpstreamAll,
		DirectUpstreams:  []string{"223.5.5.5", "127.0.0.1#6553"},
		CleanUpstreams:   []string{"https://dns.google/dns-query", "8.8.8.8:53"},
		UnifiedUpstreams: []string{"127.0.0.1:6553"},
	}
	if err := SaveGatewayDNSConfig(cfg); err != nil {
		t.Fatalf("SaveGatewayDNSConfig unexpected error: %v", err)
	}
	got, err := LoadGatewayDNSConfig()
	if err != nil {
		t.Fatalf("LoadGatewayDNSConfig unexpected error: %v", err)
	}
	if !reflect.DeepEqual(got.DirectUpstreams, []string{"223.5.5.5", "127.0.0.1:6553"}) {
		t.Fatalf("DirectUpstreams = %v", got.DirectUpstreams)
	}
	if !reflect.DeepEqual(got.UnifiedUpstreams, []string{"127.0.0.1:6553"}) {
		t.Fatalf("UnifiedUpstreams = %v", got.UnifiedUpstreams)
	}

	// 2. 拒绝环路：指向自身 127.0.0.1:1953 或 dnsmasq 127.0.0.1:53
	for _, bad := range []string{"127.0.0.1:1953", "127.0.0.1:53", "127.0.0.1#53", "127.0.0.1"} {
		if _, err := validateGatewayDNSEndpoint(bad, domain.GatewayDNSListenDefault); err == nil {
			t.Fatalf("expected loop rejection for %q", bad)
		}
	}

	// 3. 校验枚举非法值
	badCfg := domain.GatewayDNSConfig{Mode: "invalid"}
	if err := badCfg.Validate(); err == nil {
		t.Fatal("expected invalid mode error")
	}
	badUp := domain.GatewayDNSConfig{UpstreamMode: "bogus"}
	if err := badUp.Validate(); err == nil {
		t.Fatal("expected invalid upstream_mode error")
	}
}

func TestDetectDnsmasqUpstreamsAndChainFormat(t *testing.T) {
	dir := t.TempDir()
	dhcpFile := filepath.Join(dir, "dhcp")
	confDir := filepath.Join(dir, "dnsmasq.d")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// 模拟 OpenWrt UCI dhcp 配置指向本机 smartdns:6553
	if err := os.WriteFile(dhcpFile, []byte("config dnsmasq\n\tlist server '127.0.0.1#6553'\n\tlist server '/cn.example.com/223.5.5.5'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// 同时存在 mynet 自己的接管片段，探测时必须跳过它，不把 1953 误报成原始上游
	takeoverFile := filepath.Join(confDir, "99-mynet-takeover.conf")
	if err := ApplyGatewayDnsmasqTakeover(takeoverFile, "127.0.0.1:1953"); err != nil {
		t.Fatal(err)
	}
	rawTakeover, _ := os.ReadFile(takeoverFile)
	if !strings.Contains(string(rawTakeover), "no-resolv\nserver=127.0.0.1#1953\n") {
		t.Fatalf("unexpected takeover conf:\n%s", string(rawTakeover))
	}

	// 1. 不接管模式（passthrough）：清晰展示 dnsmasq[53] -> [127.0.0.1:6553(smartdns)] (未接管)
	passChain := InspectGatewayDNSChain(&domain.GatewayDNSConfig{
		Mode: domain.GatewayDNSPassthrough,
	}, nil, dhcpFile, confDir)
	if passChain.Takeover {
		t.Fatal("expected Takeover=false in passthrough mode")
	}
	wantPass := "dnsmasq[53] -> [127.0.0.1:6553(smartdns)] (未接管)"
	if passChain.Summary != wantPass {
		t.Fatalf("passthrough summary = %q, want %q", passChain.Summary, wantPass)
	}

	// 2. 接管 + all 模式：dnsmasq[53] -> mynet[1953] -> [127.0.0.1:6553(smartdns)]
	allChain := InspectGatewayDNSChain(&domain.GatewayDNSConfig{
		Mode:             domain.GatewayDNSTakeover,
		UpstreamMode:     domain.GatewayDNSUpstreamAll,
		UnifiedUpstreams: []string{"127.0.0.1:6553"},
	}, nil, dhcpFile, confDir)
	wantAll := "dnsmasq[53] -> mynet[1953] -> [127.0.0.1:6553(smartdns)]"
	if allChain.Summary != wantAll {
		t.Fatalf("takeover all summary = %q, want %q", allChain.Summary, wantAll)
	}

	// 3. 接管 + smart 模式：dnsmasq[53] -> mynet[1953] -> [direct: 223.5.5.5 | clean: 10.8.0.1]
	smartChain := InspectGatewayDNSChain(&domain.GatewayDNSConfig{
		Mode:            domain.GatewayDNSTakeover,
		UpstreamMode:    domain.GatewayDNSUpstreamSmart,
		DirectUpstreams: []string{"223.5.5.5"},
		CleanUpstreams:  []string{"10.8.0.1"},
	}, nil, dhcpFile, confDir)
	wantSmart := "dnsmasq[53] -> mynet[1953] -> [direct: 223.5.5.5 | clean: 10.8.0.1]"
	if smartChain.Summary != wantSmart {
		t.Fatalf("takeover smart summary = %q, want %q", smartChain.Summary, wantSmart)
	}

	// 4. 撤除接管片段后文件被清理
	if err := RemoveGatewayDnsmasqTakeover(takeoverFile); err != nil {
		t.Fatalf("RemoveGatewayDnsmasqTakeover: %v", err)
	}
	if _, err := os.Stat(takeoverFile); !os.IsNotExist(err) {
		t.Fatalf("expected takeover file removed, stat err=%v", err)
	}
}

func TestGatewayDNSForwarderPriorityAndNFTSink(t *testing.T) {
	rules := &domain.ProxyDomainRules{
		Direct:  []string{"cn.direct.test", "conflict.test"},
		Proxied: []string{"proxy.test", "conflict.test"},
	}
	block := &dnsAdBlock{
		enabled: true,
		suffix:  map[string]bool{"ads.test": true, "conflict.test": true},
	}

	cfg := domain.GatewayDNSConfig{
		Mode:            domain.GatewayDNSTakeover,
		UpstreamMode:    domain.GatewayDNSUpstreamSmart,
		DirectUpstreams: []string{"223.5.5.5"},
		CleanUpstreams:  []string{"10.8.0.1"},
	}
	srv := NewGatewayDNSServer(cfg, rules, block)

	// 记录每次转发命中的上游与注入的 nft 集合
	var lastUpstream string
	type sinkCall struct {
		set string
		ips []string
	}
	var sinks []sinkCall
	srv.forward = func(upstream string, query []byte, _ time.Duration) ([]byte, error) {
		lastUpstream = upstream
		qname, _ := parseDNSQuestion(query)
		switch normalizeDomainName(qname) {
		case "cn.direct.test":
			return buildTestDNSAnswerA(query, []string{"1.1.1.1"}, 120), nil
		case "proxy.test":
			return buildTestDNSAnswerA(query, []string{"8.8.4.4", "8.8.8.8"}, 120), nil
		default:
			return buildTestDNSAnswerA(query, []string{"203.0.113.10"}, 120), nil
		}
	}
	srv.nftSink = func(setName string, ips []string) error {
		sinks = append(sinks, sinkCall{set: setName, ips: append([]string{}, ips...)})
		return nil
	}

	// 1. 优先级：拦截 > 强制直连 > 强制代理 > 默认智能
	if got := srv.Classify("conflict.test"); got != GatewayDomainBlock {
		t.Fatalf("conflict.test classify = %q, want %q", got, GatewayDomainBlock)
	}
	if got := srv.Classify("sub.cn.direct.test"); got != GatewayDomainForceDirect {
		t.Fatalf("sub.cn.direct.test classify = %q, want %q", got, GatewayDomainForceDirect)
	}
	if got := srv.Classify("api.proxy.test"); got != GatewayDomainForceProxy {
		t.Fatalf("api.proxy.test classify = %q, want %q", got, GatewayDomainForceProxy)
	}
	if got := srv.Classify("normal.example.com"); got != GatewayDomainSmart {
		t.Fatalf("normal.example.com classify = %q, want %q", got, GatewayDomainSmart)
	}

	// 2. 拦截域名不转发上游、不注入 nft 集合
	lastUpstream = ""
	resp := srv.Answer(buildDNSQueryMsg("ads.test"))
	if len(resp) < 12 || lastUpstream != "" || len(sinks) != 0 {
		t.Fatalf("ads.test should be blocked without upstream/sink: upstream=%q sinks=%v", lastUpstream, sinks)
	}

	// 3. 强制直连域名：走 direct 上游并注入 @mynet_force_direct_dyn
	resp = srv.Answer(buildDNSQueryMsg("cn.direct.test"))
	if len(extractDNSAnswerAIDs(resp)) != 1 || lastUpstream != "223.5.5.5" {
		t.Fatalf("cn.direct.test upstream=%q ips=%v", lastUpstream, extractDNSAnswerAIDs(resp))
	}
	if len(sinks) != 1 || sinks[0].set != ProxySetForceDirectDyn || !reflect.DeepEqual(sinks[0].ips, []string{"1.1.1.1"}) {
		t.Fatalf("cn.direct.test sinks = %+v", sinks)
	}

	// 4. 强制代理域名：走 clean 上游并注入 @mynet_force_proxy_dyn
	sinks = nil
	resp = srv.Answer(buildDNSQueryMsg("proxy.test"))
	if lastUpstream != "10.8.0.1" {
		t.Fatalf("proxy.test upstream=%q, want 10.8.0.1", lastUpstream)
	}
	if len(sinks) != 1 || sinks[0].set != ProxySetForceProxyDyn || !reflect.DeepEqual(sinks[0].ips, []string{"8.8.4.4", "8.8.8.8"}) {
		t.Fatalf("proxy.test sinks = %+v", sinks)
	}

	// 5. 默认智能域名：走 direct 上游，且**不注入任何强制集**（交由 Layer 3 @mynet_proxy 基线裁决）
	sinks = nil
	resp = srv.Answer(buildDNSQueryMsg("normal.example.com"))
	if lastUpstream != "223.5.5.5" || len(extractDNSAnswerAIDs(resp)) != 1 {
		t.Fatalf("normal.example.com upstream=%q ips=%v", lastUpstream, extractDNSAnswerAIDs(resp))
	}
	if len(sinks) != 0 {
		t.Fatalf("normal.example.com must not touch force sets, got sinks=%+v", sinks)
	}

	// 6. 切换到 all 模式（全部塞给本机 SmartDNS 127.0.0.1:6553）：
	//    所有查询都发给 127.0.0.1:6553，同时强制代理域名仍把 A 记录注入 @mynet_force_proxy_dyn
	srv.Update(domain.GatewayDNSConfig{
		Mode:             domain.GatewayDNSTakeover,
		UpstreamMode:     domain.GatewayDNSUpstreamAll,
		UnifiedUpstreams: []string{"127.0.0.1:6553"},
	}, rules, block)
	sinks = nil
	_ = srv.Answer(buildDNSQueryMsg("proxy.test"))
	if lastUpstream != "127.0.0.1:6553" {
		t.Fatalf("all mode proxy.test upstream=%q, want 127.0.0.1:6553", lastUpstream)
	}
	if len(sinks) != 1 || sinks[0].set != ProxySetForceProxyDyn {
		t.Fatalf("all mode proxy.test must still populate force_proxy_dyn, got %+v", sinks)
	}
}
