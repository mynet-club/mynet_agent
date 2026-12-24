package embedded

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/mynet-club/mynet_agent/mynetd/nodes"
)

// MobileCLIOptions supplies host-specific hooks while keeping CLI capture,
// proxy-apply interception, and VPN service status reporting in one place.
type MobileCLIOptions struct {
	PlatformLabel    string
	VPNManagerName   string
	ProxyUpdatedNote string
	ApplyProxy       func() error
	RunCLI           func(args []string) int
}

// SeedGateways initializes conf/gateways.json from defaultGateway when absent,
// or normalizes an existing gateways.json list in place.
func SeedGateways(home, defaultGateway string, normalize func(string) string) error {
	gwPath := filepath.Join(home, "conf", "gateways.json")
	if _, err := os.Stat(gwPath); os.IsNotExist(err) {
		if strings.TrimSpace(defaultGateway) != "" {
			return WriteGateways(home, strings.Split(defaultGateway, ","), normalize)
		}
		return nil
	}
	raw, err := os.ReadFile(gwPath)
	if err != nil {
		return err
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return WriteGateways(home, list, normalize)
	}
	return nil
}

// GatewayStatusMap converts embedded runtime Status into the canonical
// localapi /api/v1/status "gateway" payload.
func GatewayStatusMap(st Status) map[string]any {
	return nodes.BuildGatewayStatus(nodes.GatewayStatusSnapshot{
		Connected:    st.Connected,
		Gateway:      st.Gateway,
		GatewayError: st.GatewayError,
		ConfigError:  st.ConfigError,
		LastError:    st.LastError,
	})
}

// MaterializeActiveProxy resolves the active online node's runtime directory
// and invokes apply(confDir). Returns nil when no online node is active.
func MaterializeActiveProxy(resolveDir func(nodeID string) (string, error), apply func(confDir string) error) error {
	nodeID := ActiveNode()
	if nodeID == "" {
		return nil
	}
	confDir, err := resolveDir(nodeID)
	if err != nil {
		return err
	}
	if confDir == "" {
		return fmt.Errorf("no active node conf dir")
	}
	return apply(confDir)
}

// ExecuteCLI runs an embedded CLI command with stdout/stderr pipe capture and
// standard mobile interceptions for `proxy apply` and `service [status]`.
func ExecuteCLI(args []string, cliMu *sync.Mutex, vpnRunning func() bool, opts MobileCLIOptions) (string, string, int) {
	if len(args) > 1 && args[0] == "proxy" && args[1] == "apply" {
		if opts.ApplyProxy != nil {
			if err := opts.ApplyProxy(); err != nil {
				return "", err.Error() + "\n", 1
			}
		}
		note := opts.ProxyUpdatedNote
		if note == "" {
			note = strings.TrimSpace(opts.PlatformLabel+" proxy.conf updated") + "\n"
		}
		return note, "", 0
	}
	if len(args) > 0 && args[0] == "service" {
		if len(args) > 1 && args[1] == "status" {
			if vpnRunning != nil && vpnRunning() {
				return "running\n", "", 0
			}
			return "stopped\n", "", 3
		}
		mgr := opts.VPNManagerName
		if mgr == "" {
			mgr = "host VPN service"
		}
		prefix := strings.TrimSpace(opts.PlatformLabel)
		if prefix != "" {
			prefix += " "
		}
		return fmt.Sprintf("%svpn managed by %s\n", prefix, mgr), "", 0
	}

	cliMu.Lock()
	defer cliMu.Unlock()

	origOut := os.Stdout
	origErr := os.Stderr
	rOut, wOut, err1 := os.Pipe()
	rErr, wErr, err2 := os.Pipe()
	if err1 != nil || err2 != nil {
		if rOut != nil {
			_ = rOut.Close()
		}
		if wOut != nil {
			_ = wOut.Close()
		}
		if rErr != nil {
			_ = rErr.Close()
		}
		if wErr != nil {
			_ = wErr.Close()
		}
		return "", "", opts.RunCLI(args)
	}
	os.Stdout = wOut
	os.Stderr = wErr

	var outBuf, errBuf bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(&outBuf, rOut)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(&errBuf, rErr)
	}()

	rc := opts.RunCLI(args)

	_ = wOut.Close()
	_ = wErr.Close()
	os.Stdout = origOut
	os.Stderr = origErr
	wg.Wait()
	_ = rOut.Close()
	_ = rErr.Close()

	return outBuf.String(), errBuf.String(), rc
}
