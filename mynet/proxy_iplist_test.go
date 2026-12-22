package mynet

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/shared"
	"github.com/mynet-club/mynet_agent/shared/domain"
)

func TestFetchProxyIPListDownloadsAndCaches(t *testing.T) {
	body := "# comment\n1.0.0.0/8\n2.0.0.0/8\n"
	sum := sha256.Sum256([]byte(body))
	ref := &domain.ProxyIPListRef{
		Source: domain.ProxyListInternational,
		URL:    "", // 填下面的 test server
		SHA256: hex.EncodeToString(sum[:]),
		Bytes:  int64(len(body)),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	ref.URL = srv.URL

	dir := t.TempDir()
	cache := ProxyListCachePath(dir, domain.ProxyListInternational)
	path, err := FetchProxyIPList(ref, cache, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if path != cache {
		t.Fatalf("path=%s", path)
	}
	got, err := os.ReadFile(cache)
	if err != nil || string(got) != body {
		t.Fatalf("缓存内容不对: %q %v", got, err)
	}
	if n := CountIPListLines(got); n != 2 {
		t.Fatalf("有效行=%d", n)
	}

	// 第二次应命中缓存（即使 server 挂了也不重下）
	srv.Close()
	if _, err := FetchProxyIPList(ref, cache, srv.Client()); err != nil {
		t.Fatalf("缓存命中仍失败: %v", err)
	}
}

func TestFetchProxyIPListRejectsBadHash(t *testing.T) {
	body := "1.0.0.0/8\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	ref := &domain.ProxyIPListRef{
		Source: domain.ProxyListChina,
		URL:    srv.URL,
		SHA256: strings.Repeat("0", 64),
	}
	_, err := FetchProxyIPList(ref, ProxyListCachePath(t.TempDir(), "china"), srv.Client())
	if err == nil || !strings.Contains(err.Error(), "校验失败") {
		t.Fatalf("坏 sha256 应被拒, got %v", err)
	}
}

func TestWriteNftSetFragment(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "interip.txt")
	if err := os.WriteFile(cache, []byte("1.0.0.0/8\n# x\n10.0.0.0/8\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteNftSetFragment(cache); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(cache + ".nft")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{
		"add set ip mynet_proxy mynet_proxy { type ipv4_addr; flags interval; }",
		"add element ip mynet_proxy mynet_proxy { 1.0.0.0/8 }",
		"add element ip mynet_proxy mynet_proxy { 10.0.0.0/8 }",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("缺 %q\n%s", want, text)
		}
	}
	if strings.Contains(text, "# x") && strings.Contains(text, "add element") {
		// 注释不得变成 element
		for _, line := range strings.Split(text, "\n") {
			if strings.Contains(line, "add element") && strings.Contains(line, "#") {
				t.Fatalf("注释进了 element: %s", line)
			}
		}
	}
}

func TestLoadIPSetFileCmds(t *testing.T) {
	snap := &shared.SystemSnapshot{Capabilities: map[string]bool{"nft": true}}
	cmds := LoadIPSetFileCmds(snap, "/var/proxy-lists/interip.txt")
	if len(cmds) != 1 || cmds[0].argv[0] != "nft" {
		t.Fatalf("nft 路径不对: %v", cmds)
	}
	snapI := &shared.SystemSnapshot{Capabilities: map[string]bool{"iptables": true}}
	cmds = LoadIPSetFileCmds(snapI, "/var/proxy-lists/chinaip.txt")
	if len(cmds) == 0 || !strings.Contains(strings.Join(cmds[len(cmds)-1].argv, " "), "ipset restore") {
		t.Fatalf("ipset 路径不对: %v", cmds)
	}
}

func TestNftForceSetFragmentFlushAndRemove(t *testing.T) {
	rules := &domain.ProxyDomainRules{
		CustomDirectIPs: []string{"198.51.100.9", "198.51.100.0/24"},
		CustomIPs:       []string{"203.0.113.7"},
	}
	frag := NftForceSetFragment(rules)
	for _, want := range []string{
		"add set ip mynet_proxy mynet_force_direct { type ipv4_addr; flags interval; }",
		"add set ip mynet_proxy mynet_force_direct_dyn { type ipv4_addr; flags timeout; timeout 15m; }",
		"add set ip mynet_proxy mynet_force_proxy { type ipv4_addr; flags interval; }",
		"add set ip mynet_proxy mynet_force_proxy_dyn { type ipv4_addr; flags timeout; timeout 15m; }",
		"flush set ip mynet_proxy mynet_force_direct",
		"flush set ip mynet_proxy mynet_force_proxy",
		"add element ip mynet_proxy mynet_force_direct { 198.51.100.0/24 }",
		"add element ip mynet_proxy mynet_force_proxy { 203.0.113.7/32 }",
	} {
		if !strings.Contains(frag, want) {
			t.Fatalf("缺少 %q\n%s", want, frag)
		}
	}
	for _, forbid := range []string{
		"flush set ip mynet_proxy mynet_proxy\n",
		"flush set ip mynet_proxy mynet_force_direct_dyn",
		"flush set ip mynet_proxy mynet_force_proxy_dyn",
	} {
		if strings.Contains(frag, forbid) {
			t.Fatalf("不应包含 %q\n%s", forbid, frag)
		}
	}

	fragAfterRemove := NftForceSetFragment(&domain.ProxyDomainRules{})
	if !strings.Contains(fragAfterRemove, "flush set ip mynet_proxy mynet_force_proxy") {
		t.Fatalf("拿掉后应 flush 强制代理集:\n%s", fragAfterRemove)
	}
	if strings.Contains(fragAfterRemove, "203.0.113.7") || strings.Contains(fragAfterRemove, "198.51.100.0/24") {
		t.Fatalf("拿掉的强制 IP 不应残留:\n%s", fragAfterRemove)
	}

	dyn := NftDynamicForceElements(ProxySetForceProxyDyn, []string{"1.1.1.1", "1.1.1.1", "8.8.8.8"})
	if strings.Count(dyn, "add element ip mynet_proxy mynet_force_proxy_dyn") != 2 {
		t.Fatalf("动态强制集去重失败:\n%s", dyn)
	}
}
