package mobilebridge

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestGateway(t *testing.T) {
	for in, want := range map[string]string{
		"https://gw.example.org": "wss://gw.example.org/v1/node/connect",
		"ws://[::1]:8443/test":   "ws://[::1]:8443/test",
		"localhost:8080":         "wss://localhost:8080/v1/node/connect",
		"gw.example.org:0":       "", "gw.example.org:65536": "", "gw.example.org?x=1": "", "gw.example.org#x": "", "user@gw.example.org": "", "badhost": "", "999.1.1.1": "",
	} {
		if got := CanonicalGatewayURL(in); got != want {
			t.Errorf("%q got %q want %q", in, got, want)
		}
	}
}

func TestPolicyGeneration(t *testing.T) {
	m := NewMatcher("")
	defer m.Stop()
	for _, domain := range []string{"first.example", "second.example"} {
		home := t.TempDir()
		for path, data := range map[string]string{"var/proxy/proxy-domains.txt": strings.Repeat(domain+"\n", 20), "conf/local/custom_proxy_domains.txt": "*.custom." + domain + " # local", "conf/local/custom_direct_domains.txt": "direct." + domain} {
			file := filepath.Join(home, path)
			if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
		}
		m.InitFromHome(home)
		if !m.ShouldProxy(domain) || m.ShouldProxy("direct."+domain) || !m.ShouldProxy("api.custom."+domain) {
			t.Fatal("policy mismatch")
		}
		var wg sync.WaitGroup
		wg.Add(1)
		go func() { defer wg.Done(); m.ReloadCustom() }()
		m.Stop()
		wg.Wait()
		if m.ShouldProxy(domain) || m.ShouldProxy("api.custom."+domain) {
			t.Fatal("policy survived stop")
		}
		if _, err := m.RefreshBaselineNow(); err == nil {
			t.Fatal("refresh admitted after stop")
		}
	}
}
