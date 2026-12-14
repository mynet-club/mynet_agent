package localapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAllMCPToolsHaveChineseTitle(t *testing.T) {
	defs := mcpToolDefinitions()
	for _, d := range defs {
		if strings.TrimSpace(d.Title) == "" {
			t.Errorf("tool %q is missing short Chinese Title", d.Name)
		}
	}
}

func TestMCPRemoteSetGatewayDNSNeedsInputAndPreflight(t *testing.T) {
	srv := NewServer(Config{})

	out, isErr := srv.mcpRemoteSetGatewayDNS(map[string]any{})
	if isErr {
		t.Fatalf("expected needs_input, got error: %v", out)
	}
	m, _ := out.(map[string]any)
	if m["needs_input"] != true {
		t.Fatalf("expected needs_input=true, got %v", m)
	}

	_, isErr = srv.mcpRemoteSetGatewayDNS(map[string]any{
		"transport":  "ssh",
		"target":     "arthur@192.168.0.20",
		"gateway_ip": "not-an-ip",
	})
	if !isErr {
		t.Fatalf("expected invalid gateway_ip to be rejected")
	}

	prevExec := mcpRemoteExecOverride
	defer func() { mcpRemoteExecOverride = prevExec }()
	mcpRemoteExecOverride = func(ctx context.Context, transport, target string, port int, localUser, stdin, script string) (string, error) {
		return "OS=Linux\nARCH=x86_64\nDEFAULT_GW=default via 192.168.0.1 dev eth0\n", nil
	}
	out, isErr = srv.mcpRemoteSetGatewayDNS(map[string]any{
		"transport":  "ssh",
		"target":     "arthur@192.168.0.20",
		"target_os":  "linux",
		"gateway_ip": "192.168.0.16",
	})
	if isErr {
		t.Fatalf("expected dry_run with preflight, got error: %v", out)
	}
	m, _ = out.(map[string]any)
	if m["dry_run"] != true {
		t.Fatalf("expected dry_run=true, got %v", m)
	}
	if _, ok := m["preflight"]; !ok {
		t.Fatalf("expected preflight info in dry_run response: %v", m)
	}

	ps := buildWindowsSetGatewayDNSPS("192.168.0.16", "192.168.0.16")
	if !strings.Contains(ps, "mynet-gw-backup.json") || !strings.Contains(ps, "Set-DnsClientServerAddress") {
		t.Fatalf("unexpected windows script: %s", ps)
	}
}

func TestMCPRemoteDeployOpenWrtNeedsInputAndValidation(t *testing.T) {
	srv := NewServer(Config{})

	out, isErr := srv.mcpRemoteDeployOpenWrt(map[string]any{})
	if isErr {
		t.Fatalf("expected needs_input, got error: %v", out)
	}
	m, _ := out.(map[string]any)
	if m["needs_input"] != true {
		t.Fatalf("expected needs_input=true, got %v", m)
	}

	_, isErr = srv.mcpRemoteDeployOpenWrt(map[string]any{
		"transport": "orb",
		"target":    "owrt-vm",
		"node_name": "openwrt-home",
	})
	if !isErr {
		t.Fatalf("expected non-ssh transport for openwrt to be rejected")
	}

	ctlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/d/apps.json":
			_, _ = w.Write([]byte(`{"products":{}}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer ctlSrv.Close()
	prevBase, prevClient := mcpCTLBaseURLOverride, mcpCTLHTTPClient
	mcpCTLBaseURLOverride, mcpCTLHTTPClient = ctlSrv.URL, ctlSrv.Client()
	defer func() {
		mcpCTLBaseURLOverride, mcpCTLHTTPClient = prevBase, prevClient
	}()

	prevExec := mcpRemoteExecOverride
	defer func() { mcpRemoteExecOverride = prevExec }()
	mcpRemoteExecOverride = func(ctx context.Context, transport, target string, port int, localUser, stdin, script string) (string, error) {
		return "ARCH=x86_64\nRELEASE=OpenWrt 24.10.0\nOVERLAY_FREE=120.5M\nPKG_MGR=opkg\n", nil
	}
	out, isErr = srv.mcpRemoteDeployOpenWrt(map[string]any{
		"transport": "ssh",
		"target":    "root@192.168.0.2",
		"node_name": "openwrt-home",
	})
	if isErr {
		t.Fatalf("expected dry_run with preflight, got error: %v", out)
	}
	m, _ = out.(map[string]any)
	if m["dry_run"] != true || m["preflight"] == nil {
		t.Fatalf("expected dry_run + preflight, got %v", m)
	}
}
