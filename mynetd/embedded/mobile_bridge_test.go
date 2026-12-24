package embedded

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestSeedGatewaysInitializesAndNormalizes(t *testing.T) {
	home := t.TempDir()
	norm := func(raw string) string {
		s := strings.TrimSpace(raw)
		if s == "" {
			return ""
		}
		if !strings.HasPrefix(s, "wss://") {
			return "wss://" + strings.TrimPrefix(s, "https://") + "/ws"
		}
		return s
	}

	if err := SeedGateways(home, "https://gw1.example, https://gw2.example", norm); err != nil {
		t.Fatalf("SeedGateways initial failed: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(home, "conf", "gateways.json"))
	if err != nil {
		t.Fatalf("read gateways.json: %v", err)
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatalf("unmarshal gateways.json: %v", err)
	}
	if len(list) != 2 || list[0] != "wss://gw1.example/ws" || list[1] != "wss://gw2.example/ws" {
		t.Fatalf("unexpected seeded gateways: %v", list)
	}

	// Re-seeding with an existing legacy file normalizes it in place.
	if err := os.WriteFile(filepath.Join(home, "conf", "gateways.json"), []byte(`["https://legacy.example"]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SeedGateways(home, "https://ignored.example", norm); err != nil {
		t.Fatalf("SeedGateways normalize failed: %v", err)
	}
	raw, _ = os.ReadFile(filepath.Join(home, "conf", "gateways.json"))
	list = nil
	_ = json.Unmarshal(raw, &list)
	if len(list) != 1 || list[0] != "wss://legacy.example/ws" {
		t.Fatalf("expected existing file normalized, got %v", list)
	}
}

func TestGatewayStatusMapPreservesConfigAndGatewayErrors(t *testing.T) {
	got := GatewayStatusMap(Status{
		Connected:    false,
		Gateway:      "wss://gw.example/ws",
		GatewayError: "ws offline",
		ConfigError:  "bundle apply failed",
	})
	if got["connected"] != false || got["gateway"] != "wss://gw.example/ws" {
		t.Fatalf("unexpected gateway map: %#v", got)
	}
	if got["last_error"] != "bundle apply failed" || got["config_error"] != "bundle apply failed" || got["gateway_error"] != "ws offline" {
		t.Fatalf("expected separated config/gateway errors, got %#v", got)
	}
}

func TestExecuteCLIInterceptionsAndPipeCapture(t *testing.T) {
	var mu sync.Mutex
	applied := false
	running := true
	opts := MobileCLIOptions{
		PlatformLabel:    "android",
		VPNManagerName:   "GnbVpnService",
		ProxyUpdatedNote: "android proxy.conf updated for libgnb.so\n",
		ApplyProxy: func() error {
			applied = true
			return nil
		},
		RunCLI: func(args []string) int {
			fmt.Fprint(os.Stdout, "hello-out")
			fmt.Fprint(os.Stderr, "hello-err")
			return 0
		},
	}

	out, stderr, rc := ExecuteCLI([]string{"proxy", "apply"}, &mu, func() bool { return running }, opts)
	if rc != 0 || !applied || !strings.Contains(out, "libgnb.so") || stderr != "" {
		t.Fatalf("unexpected proxy apply result: out=%q err=%q rc=%d applied=%v", out, stderr, rc, applied)
	}

	out, _, rc = ExecuteCLI([]string{"service", "status"}, &mu, func() bool { return true }, opts)
	if rc != 0 || out != "running\n" {
		t.Fatalf("expected running/0, got %q/%d", out, rc)
	}
	out, _, rc = ExecuteCLI([]string{"service", "status"}, &mu, func() bool { return false }, opts)
	if rc != 3 || out != "stopped\n" {
		t.Fatalf("expected stopped/3, got %q/%d", out, rc)
	}
	out, _, rc = ExecuteCLI([]string{"service", "start"}, &mu, func() bool { return false }, opts)
	if rc != 0 || !strings.Contains(out, "GnbVpnService") {
		t.Fatalf("unexpected service start interception: %q/%d", out, rc)
	}

	out, stderr, rc = ExecuteCLI([]string{"config", "status"}, &mu, func() bool { return false }, opts)
	if rc != 0 || out != "hello-out" || stderr != "hello-err" {
		t.Fatalf("unexpected pipe capture: out=%q err=%q rc=%d", out, stderr, rc)
	}
}
