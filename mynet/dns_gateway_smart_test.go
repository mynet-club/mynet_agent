package mynet

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func smartFixture() SmartDNSPlan {
	return SmartDNSPlan{Generation: 1, Listen: "0.0.0.0:15353", ProtectedListen: "0.0.0.0:15354", Local: []string{"127.0.0.1:6053"}, Trusted: []string{"https://1.1.1.1/dns-query"}, ProtectedLAN: []string{"192.0.2.0/24"}, Sources: map[string]SmartDNSSource{
		"192.0.2.11": {View: "shop", Bind: "198.18.254.1", Scope: "only_list", Proxied: []string{"example.com"}},
		"192.0.2.12": {View: "shop", Bind: "198.18.254.2", Scope: "all_external"},
	}}
}

func TestSmartDNSPlanAndStatus(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	t.Setenv("MYNET_CONFIG_HOME", t.TempDir())
	t.Setenv("MYNET_DATA_HOME", t.TempDir())
	p := smartFixture()
	if e := SaveSmartDNSPlan(p); e != nil {
		t.Fatal(e)
	}
	if e := smartWrite(smartStatusPath(), SmartDNSStatus{Generation: 1, Ready: true, UpdatedAt: time.Now().Unix()}); e != nil {
		t.Fatal(e)
	}
	if st, e := LoadSmartDNSStatus(); e != nil || !st.Ready {
		t.Fatal(st, e)
	}
	p.Generation = 2
	if e := SaveSmartDNSPlan(p); e != nil {
		t.Fatal(e)
	}
	if st, e := LoadSmartDNSStatus(); e == nil || st.Ready {
		t.Fatal("accepted stale generation")
	}
	if e := RemoveSmartDNSPlan(); e != nil {
		t.Fatal(e)
	}
	for _, ep := range []string{"127.0.0.1:53", "0.0.0.0:53", "127.0.0.1:15354", "127.0.0.1:15353", "https://a:b@127.0.0.1/dns-query", "https://192.168.1.1/dns-query", "https://dns.example.com/dns-query?key=test"} {
		p.Local = []string{ep}
		if p.Validate() == nil {
			t.Errorf("accepted %q", ep)
		}
	}
	p = smartFixture()
	p.Trusted = []string{"192.0.2.3:53"}
	if p.Validate() == nil {
		t.Fatal("accepted cleartext trusted endpoint")
	}
	p.Trusted = []string{"8.8.8.8"}
	if got := p.pools()["trusted"]; len(got) != 1 || got[0] != "https://8.8.8.8/dns-query" {
		t.Fatal(got)
	}
}

func TestSmartDNSHealthHysteresis(t *testing.T) {
	item := &smartEndpoint{}
	now := time.Unix(1000, 0)
	for i := 0; i < 3; i++ {
		item.observe(now, time.Second, errors.New("timeout"), false)
	}
	if item.snapshot().State != "unavailable" {
		t.Fatal(item.snapshot())
	}
	item.observe(now.Add(time.Second), time.Millisecond, nil, true)
	if item.snapshot().State != "unavailable" {
		t.Fatal("premature recovery")
	}
	item.observe(now.Add(35*time.Second), time.Millisecond, nil, true)
	if item.snapshot().State != "healthy" {
		t.Fatal(item.snapshot())
	}
	item.observe(now.Add(36*time.Second), time.Millisecond, &tls.CertificateVerificationError{}, false)
	if item.snapshot().State != "unavailable" {
		t.Fatal("invalid certificate did not isolate immediately")
	}
}

func TestSmartDNSViewAndTargetCommit(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	t.Setenv("MYNET_CONFIG_HOME", t.TempDir())
	t.Setenv("MYNET_DATA_HOME", t.TempDir())
	p := smartFixture()
	p.Trusted = []string{"https://dns.example.com/dns-query"}
	local, localCount := viewUpstream(t, "192.0.2.75")
	private, privateCount := viewUpstream(t, "10.0.0.5")
	p.Local = []string{local}
	p.PrivateUpstreams = []string{private}
	s := newSmartDNSRuntime(p, nil)
	counts := map[string]*atomic.Int32{}
	for bind, addr := range map[string]string{"": "198.51.100.77", "198.18.254.1": "198.51.100.1", "198.18.254.2": "198.51.100.2"} {
		count := new(atomic.Int32)
		counts[bind] = count
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			count.Add(1)
			q, e := io.ReadAll(r.Body)
			if e != nil {
				t.Error(e)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(buildTestDNSAnswerA(q, []string{addr}, 120))
		}))
		t.Cleanup(srv.Close)
		roots := x509.NewCertPool()
		roots.AddCert(srv.Certificate())
		tr := s.transports[bind]
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "example.com"}
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
		}
		t.Cleanup(tr.CloseIdleConnections)
	}
	calls := 0
	s.install = func(src string, ips []string, ttl time.Duration) error {
		calls++
		if src != "192.0.2.11" || len(ips) != 1 || ips[0] != "198.51.100.1" || ttl <= 0 {
			t.Fatal("invalid dynamic rule", src, ips, ttl)
		}
		return nil
	}
	check := func(ip, name string, protected bool, want string) {
		t.Helper()
		q := buildDNSQueryMsg(name)
		a := s.answer(context.Background(), netip.MustParseAddr(ip), protected, q)
		if len(a) < 12 {
			t.Fatal("missing answer")
		}
		if want == "" {
			if a[3]&15 != 2 {
				t.Fatalf("expected failure %x", a)
			}
			return
		}
		if ips := extractDNSAnswerAIDs(a); len(ips) != 1 || ips[0] != want {
			t.Fatalf("src=%s name=%s got=%v want=%s", ip, name, ips, want)
		}
	}
	check("192.0.2.11", "shop.example.com", false, "198.51.100.1")
	check("192.0.2.12", "shop.example.com", false, "198.51.100.2")
	check("192.0.2.11", "shop.example.com", false, "198.51.100.1")
	check("192.0.2.11", "other.example.net", false, "192.0.2.75")
	check("192.0.2.11", "other.example.net", true, "198.51.100.77")
	check("192.0.2.12", "nas.lan", true, "10.0.0.5")
	check("192.0.2.90", "nas.lan", true, "")
	check("192.0.2.90", "unknown.example.com", false, "")
	check("203.0.113.1", "unknown.example.com", true, "")
	if calls != 2 || counts["198.18.254.1"].Load() != 1 || counts["198.18.254.2"].Load() != 1 || counts[""].Load() != 1 || privateCount.Load() != 1 || localCount.Load() != 1 {
		t.Fatal("cache or pool mismatch")
	}
	s.install = func(string, []string, time.Duration) error { return errors.New("nft failed") }
	check("192.0.2.11", "shop.example.com", false, "")
	s.current = func() bool { return false }
	check("192.0.2.12", "shop.example.com", false, "")
}

func TestSmartDNSRejectRebinding(t *testing.T) {
	q := buildDNSQueryMsg("shop.example.org")
	a := buildTestDNSAnswerA(q, []string{"10.20.30.40"}, 120)
	if smartAnswerOK(q, a, false) || !smartAnswerOK(q, a, true) {
		t.Fatal("rebinding guard")
	}
	binary.BigEndian.PutUint16(a, 11)
	if smartAnswerOK(q, a, true) {
		t.Fatal("mismatched response")
	}
}

func TestSmartDNSPreservesUnmanagedConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "99-mynet-takeover.conf")
	if e := os.WriteFile(path, []byte("server=10.0.0.53\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if ApplyGatewayDnsmasqTakeover(path, "127.0.0.1:1953") == nil {
		t.Fatal("replaced an unmanaged file")
	}
	if b, e := os.ReadFile(path); e != nil || string(b) != "server=10.0.0.53\n" {
		t.Fatal("existing file changed")
	}
}

func TestDetectHostDNSEnv(t *testing.T) {
	t.Run("openwrt_dnsmasq_with_custom_smartdns", func(t *testing.T) {
		dir := t.TempDir()
		dhcp := filepath.Join(dir, "dhcp")
		if err := os.WriteFile(dhcp, []byte("config dnsmasq\n\tlist server '127.0.0.1#6053'\n"), 0644); err != nil {
			t.Fatal(err)
		}
		env := detectHostDNSEnv(hostDNSPaths{
			openwrtDHCP:  dhcp,
			inspectPaths: []string{dhcp},
		})
		if env.Kind != "openwrt-dnsmasq" || env.PrivateUpstream != "127.0.0.1:53" || env.MynetTakeover {
			t.Fatalf("unexpected openwrt env: %+v", env)
		}
		if len(env.Upstreams) != 1 || env.Upstreams[0] != "127.0.0.1:6053" {
			t.Fatalf("unexpected upstreams: %v", env.Upstreams)
		}
	})

	t.Run("openwrt_dnsmasq_mynet_takeover_avoids_loop", func(t *testing.T) {
		dir := t.TempDir()
		dhcp := filepath.Join(dir, "dhcp")
		takeover := filepath.Join(dir, "99-mynet-takeover.conf")
		if err := os.WriteFile(dhcp, []byte("config dnsmasq\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := ApplyGatewayDnsmasqTakeover(takeover, "127.0.0.1:1953"); err != nil {
			t.Fatal(err)
		}
		env := detectHostDNSEnv(hostDNSPaths{
			openwrtDHCP:  dhcp,
			takeoverConf: takeover,
			inspectPaths: []string{dhcp, takeover},
		})
		if env.Kind != "openwrt-dnsmasq" || !env.MynetTakeover || env.PrivateUpstream != "" {
			t.Fatalf("expected takeover loop guard, got: %+v", env)
		}
	})

	t.Run("systemd_resolved_extracts_real_upstreams", func(t *testing.T) {
		dir := t.TempDir()
		etcResolv := filepath.Join(dir, "etc-resolv.conf")
		runResolv := filepath.Join(dir, "run-resolv.conf")
		if err := os.WriteFile(etcResolv, []byte("nameserver 127.0.0.53\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(runResolv, []byte("nameserver 223.5.5.5\nnameserver 119.29.29.29\n"), 0644); err != nil {
			t.Fatal(err)
		}
		env := detectHostDNSEnv(hostDNSPaths{
			systemdResolv: runResolv,
			etcResolv:     etcResolv,
			inspectPaths:  []string{etcResolv, runResolv},
		})
		if env.Kind != "systemd-resolved" || env.PrivateUpstream != "127.0.0.53:53" {
			t.Fatalf("unexpected systemd-resolved env: %+v", env)
		}
		if len(env.Upstreams) != 2 || env.Upstreams[0] != "223.5.5.5" || env.Upstreams[1] != "119.29.29.29" {
			t.Fatalf("stub address leaked or upstreams missing: %v", env.Upstreams)
		}
	})

	t.Run("plain_resolv_conf", func(t *testing.T) {
		dir := t.TempDir()
		etcResolv := filepath.Join(dir, "resolv.conf")
		if err := os.WriteFile(etcResolv, []byte("nameserver 192.168.1.1\n"), 0644); err != nil {
			t.Fatal(err)
		}
		env := detectHostDNSEnv(hostDNSPaths{
			etcResolv:    etcResolv,
			inspectPaths: []string{etcResolv},
		})
		if env.Kind != "resolv.conf" || env.PrivateUpstream != "" || len(env.Upstreams) != 1 || env.Upstreams[0] != "192.168.1.1" {
			t.Fatalf("unexpected resolv.conf env: %+v", env)
		}
	})
}

func TestSmartDNSPrivateSystemdResolvedAndBypassHook(t *testing.T) {
	p := smartFixture()
	if ep, err := p.endpoint("127.0.0.53:53", "private"); err != nil || ep != "127.0.0.53:53" {
		t.Fatalf("expected systemd-resolved allowed in private pool, got ep=%q err=%v", ep, err)
	}
	if _, err := p.endpoint("127.0.0.53:53", "local"); err == nil {
		t.Fatal("expected loopback:53 rejected in local pool")
	}

	up, _ := viewUpstream(t, "198.51.100.9")
	oldCtrl := smartWireDialControl
	defer func() { smartWireDialControl = oldCtrl }()
	var called atomic.Int32
	smartWireDialControl = func(network, address string, c syscall.RawConn) error {
		called.Add(1)
		return nil
	}
	q := buildDNSQueryMsg("example.com")
	if _, err := smartWire(context.Background(), up, "", q, false); err != nil {
		t.Fatal(err)
	}
	if called.Load() != 1 {
		t.Fatalf("expected dial control invoked once for unbound smartWire, got %d", called.Load())
	}
}
