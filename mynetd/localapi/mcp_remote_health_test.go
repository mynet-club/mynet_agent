package localapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestMCPRemoteCheckHealth_NeedsInputWhenEmpty(t *testing.T) {
	s := NewServer(Config{})
	out, isErr := s.mcpRemoteCheckHealth(map[string]any{})
	if isErr {
		t.Fatalf("unexpected error: %v", out)
	}
	m := out.(map[string]any)
	if m["needs_input"] != true {
		t.Fatalf("expected needs_input=true, got %v", m)
	}
	qs, ok := m["questions"].([]remoteDeployQuestion)
	if !ok || len(qs) < 3 {
		t.Fatalf("expected interactive questions, got %#v", m["questions"])
	}
}

func TestMCPRemoteCheckHealth_APIByNodeNameAndTokenRedaction(t *testing.T) {
	origHTTP := remoteHealthHTTPDo
	t.Cleanup(func() { remoteHealthHTTPDo = origHTTP })

	var requested []string
	var authHeader string
	remoteHealthHTTPDo = func(req *http.Request, _ time.Duration) (*http.Response, error) {
		requested = append(requested, req.URL.String())
		authHeader = req.Header.Get("Authorization")
		body := `{"success":true,"data":{"version":"v0.5.0-rc.8","status":"running","echo":"tok-secret-999"}}`
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(body)),
			Header:     make(http.Header),
		}, nil
	}

	s := NewServer(Config{})
	s.Ops = func(argv []string) (any, error) {
		if len(argv) > 0 && argv[0] == "node-status" {
			return map[string]any{
				"stdout": `{"status":"running","peers":[{"node_id":"42","name":"office-gw","overlay_ip":"10.10.0.2/24"}]}`,
			}, nil
		}
		return map[string]any{"stdout": `{}`}, nil
	}

	out, isErr := s.mcpRemoteCheckHealth(map[string]any{
		"mode":      "api",
		"node_name": "office-gw",
		"api_token": "tok-secret-999",
	})
	if isErr {
		t.Fatalf("unexpected error: %v", out)
	}
	m := out.(map[string]any)
	if m["overall_status"] != "healthy" || m["channel_used"] != "api" || m["api_reachable"] != true {
		t.Fatalf("unexpected result: %#v", m)
	}
	if authHeader != "Bearer tok-secret-999" {
		t.Fatalf("expected Authorization header, got %q", authHeader)
	}
	if len(requested) == 0 || !strings.Contains(requested[0], "10.10.0.2:8096/api/v1/status") {
		t.Fatalf("expected resolved virtual IP request, got %v", requested)
	}
	apiMap := m["api"].(map[string]any)
	statusMap := apiMap["status"].(map[string]any)
	if strings.Contains(statusMap["echo"].(string), "tok-secret-999") {
		t.Fatalf("token leaked into response: %v", statusMap["echo"])
	}
}

func TestMCPRemoteCheckHealth_AutoFallbackToSSHWithLogs(t *testing.T) {
	origHTTP := remoteHealthHTTPDo
	origExec := mcpRemoteExecOverride
	t.Cleanup(func() {
		remoteHealthHTTPDo = origHTTP
		mcpRemoteExecOverride = origExec
	})

	remoteHealthHTTPDo = func(_ *http.Request, _ time.Duration) (*http.Response, error) {
		return nil, errors.New("dial tcp 10.10.0.2:8096: i/o timeout")
	}

	var gotScript string
	mcpRemoteExecOverride = func(_ context.Context, transport, target string, port int, _ string, _ string, script string) (string, error) {
		gotScript = script
		if transport != "ssh" || target != "root@192.168.1.20" || port != 22 {
			t.Fatalf("unexpected ssh args: %s %s %d", transport, target, port)
		}
		return strings.Join([]string{
			"hostname=edge-01",
			"os=Linux",
			"arch=x86_64",
			"distro=ubuntu",
			"mynet_bin=/usr/local/bin/mynet",
			"mynet_version=v0.5.0-rc.8",
			"mynetd_running=true",
			"gnb_running=true",
			"service_state=active",
			"tunnel_iface=gnb_tun UP 10.10.0.2/24",
			"remote_local_api=HTTP 200",
			"===LOGS_BEGIN===",
			"2026-12-15 ERR tunnel keepalive timeout",
			"2026-12-15 WARN retry peer handshake",
			"===LOGS_END===",
		}, "\n"), nil
	}

	s := NewServer(Config{})
	out, isErr := s.mcpRemoteCheckHealth(map[string]any{
		"mode":    "auto",
		"api_url": "10.10.0.2:8096",
		"target":  "root@192.168.1.20",
	})
	if isErr {
		t.Fatalf("unexpected error: %v", out)
	}
	m := out.(map[string]any)
	if m["api_reachable"] != false || m["ssh_reachable"] != true || m["channel_used"] != "ssh" {
		t.Fatalf("expected ssh fallback, got %#v", m)
	}
	if m["overall_status"] != "degraded" {
		t.Fatalf("expected degraded when local healthy but cross-network API unreachable, got %v", m["overall_status"])
	}
	if !strings.Contains(gotScript, "tail -n 30") {
		t.Fatalf("expected default 30 error log lines in SSH script")
	}
	sshMap := m["ssh"].(map[string]any)
	logs := sshMap["recent_error_logs"].([]string)
	if len(logs) != 2 {
		t.Fatalf("expected 2 parsed log lines, got %v", logs)
	}
}

func TestMCPRemoteCheckHealth_SSHAuthFailureReturnsSetupGuide(t *testing.T) {
	origExec := mcpRemoteExecOverride
	t.Cleanup(func() { mcpRemoteExecOverride = origExec })

	mcpRemoteExecOverride = func(_ context.Context, _ string, _ string, _ int, _ string, _ string, _ string) (string, error) {
		return "", errors.New("Permission denied (publickey)")
	}

	s := NewServer(Config{})
	out, isErr := s.mcpRemoteCheckHealth(map[string]any{
		"mode":   "ssh",
		"target": "root@192.168.1.50",
	})
	if isErr {
		t.Fatalf("unexpected error flag: %v", out)
	}
	m := out.(map[string]any)
	if m["overall_status"] != "unreachable" || m["ssh_reachable"] != false {
		t.Fatalf("expected unreachable, got %#v", m)
	}
	if m["ssh_setup_guide"] == nil {
		t.Fatalf("expected ssh_setup_guide on SSH failure")
	}
}

func TestMCPRemoteCheckHealth_ValidationRejectsBadSchemeAndTarget(t *testing.T) {
	s := NewServer(Config{})
	if _, isErr := s.mcpRemoteCheckHealth(map[string]any{
		"mode":    "api",
		"api_url": "file:///etc/passwd",
	}); !isErr {
		t.Fatalf("expected error for non-http scheme")
	}
	if _, isErr := s.mcpRemoteCheckHealth(map[string]any{
		"mode":   "ssh",
		"target": "root@1.2.3.4;rm -rf /",
	}); !isErr {
		t.Fatalf("expected error for invalid ssh target")
	}
}
