package mynet

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/utc"
)

// cmdUTCCoordinate is the persistent local coordination entry. It runs in the
// executor, not in mynetd: no new daemon, no remote arbitrary binary/trust
// flags, and the management channel never depends on the pair being changed.
func cmdUTCCoordinate(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: mynet utc coordinate run --install FILE --trust FILE --plan FILE\n"+
			"       mynet utc coordinate resume --install FILE --trust FILE --scope S --pair N\n"+
			"       mynet utc coordinate status --install FILE --scope S --pair N")
		return 2
	}
	action := args[0]
	flags := flag.NewFlagSet("utc coordinate "+action, flag.ContinueOnError)
	install := flags.String("install", "", "installed coordinator execution descriptor")
	trust := flags.String("trust", "", "installed static trust configuration")
	planFile := flags.String("plan", "", "pair plan JSON")
	planJSON := flags.String("plan-json", "", "pair plan JSON content (written by the trusted caller)")
	scope := flags.String("scope", "", "UTC scope")
	pair := flags.Uint64("pair", 0, "UTC pair id")
	if err := flags.Parse(args[1:]); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		return 2
	}
	// Trust roots and execution descriptors are local installation state. When
	// flags are omitted they resolve to the installed UTC directory; a remote
	// request can never substitute its own binary or trust root.
	if *install == "" {
		*install = defaultUTCInstallPath()
	}
	if *trust == "" {
		*trust = defaultUTCTrustPath()
	}
	if action != "run" && action != "resume" && action != "status" {
		return 2
	}
	store, nodes, err := utc.LoadCoordinatorInstall(*install)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	switch action {
	case "status":
		if *planFile != "" || *planJSON != "" || *scope == "" || *pair == 0 {
			return 2
		}
		record, err := utc.CoordinateStatus(store, *scope, *pair)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if record == nil {
			fmt.Fprintln(os.Stderr, "no durable operation for this pair")
			return 1
		}
		_ = json.NewEncoder(os.Stdout).Encode(record)
		return 0
	case "run", "resume":
		if action == "run" && ((*planFile == "" && *planJSON == "") ||
			(*planFile != "" && *planJSON != "") || *scope != "" || *pair != 0) {
			return 2
		}
		if action == "resume" && (*planFile != "" || *planJSON != "" || *scope == "" || *pair == 0) {
			return 2
		}
		authority, err := utc.LoadStaticAuthority(*trust)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		var record utc.Record
		if action == "run" {
			var plan utc.Plan
			if *planJSON != "" {
				plan, err = utc.ParsePlan([]byte(*planJSON))
			} else {
				plan, err = utc.LoadPlan(*planFile)
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			record, err = utc.RunPlan(ctx, store, nodes, authority, plan)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
			}
		} else {
			record, err = utc.ResumePair(ctx, store, nodes, authority, *scope, *pair)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
			}
		}
		_ = json.NewEncoder(os.Stdout).Encode(record)
		if err != nil {
			return 1
		}
		if record.Phase != "EFFECTIVE" && record.Phase != "BLOCKED" {
			return 1
		}
		return 0
	default:
		return 2
	}
}

// UpgradeUTCHealthy probes the local UTC control plane after an upgrade.
// It checks only local sockets/processes and never depends on external internet
// or remote peer reachability.
func UpgradeUTCHealthy(home, unit string) error {
	switch unit {
	case "utcd":
		sock := resolveUTCDControlSocket(home)
		if sock == "" {
			return fmt.Errorf("utcd control socket not ready")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := utc.UTCDStatus(ctx, sock)
		return err
	case "utc-edge":
		return checkUTCEdgeHealthy(home)
	default:
		return nil
	}
}

func checkUTCEdgeHealthy(home string) error {
	if sock := strings.TrimSpace(os.Getenv("MYNET_UTC_EDGE_SOCK")); sock != "" {
		return dialUnixControlSocket(sock, "utc-edge")
	}
	if sock := resolveUTCEdgeSocket(home); sock != "" {
		return dialUnixControlSocket(sock, "utc-edge")
	}
	if checked, err := probeUTCRelayLocalAPI(); checked {
		return err
	}
	if port := resolveUTCEdgeListenPort(home); port > 0 {
		return dialLocalLoopbackPort(port)
	}
	return errors.New("utc-edge health probe failed: no control socket, localapi relay status, or listen_endpoint")
}

func dialUnixControlSocket(sock, label string) error {
	conn, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		return fmt.Errorf("%s control socket not ready: %w", label, err)
	}
	_ = conn.Close()
	return nil
}

func dialLocalLoopbackPort(port uint16) error {
	var lastErr error
	for _, host := range []string{"127.0.0.1", "::1"} {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))), 2*time.Second)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		lastErr = err
	}
	return fmt.Errorf("utc-edge local listener port %d not ready: %w", port, lastErr)
}

func probeUTCRelayLocalAPI() (bool, error) {
	base := strings.TrimSpace(os.Getenv("MYNET_LOCAL_API"))
	if base == "" {
		base = "127.0.0.1:8096"
	}
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		base = "http://" + base
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(strings.TrimRight(base, "/") + "/api/v1/utc/relay/status")
	if err != nil {
		return false, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, nil
	}
	var env struct {
		Success bool `json:"success"`
		Data    struct {
			Enabled    bool   `json:"enabled"`
			Running    bool   `json:"running"`
			ListenPort uint16 `json:"listen_port"`
			LastError  string `json:"last_error"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil || !env.Success {
		return false, nil
	}
	if !env.Data.Enabled {
		return false, nil
	}
	if !env.Data.Running {
		return true, errors.New("utc-edge relay is enabled but not running")
	}
	if msg := strings.TrimSpace(env.Data.LastError); msg != "" {
		return true, fmt.Errorf("utc-edge relay reported error: %s", msg)
	}
	if env.Data.ListenPort > 0 {
		if err := dialLocalLoopbackPort(env.Data.ListenPort); err != nil {
			return true, err
		}
	}
	return true, nil
}

func resolveUTCEdgeSocket(home string) string {
	var candidates []string
	if home != "" {
		candidates = append(candidates, filepath.Join(home, "var", "utc", "edge.sock"))
	}
	candidates = append(candidates, "/run/utc/edge.sock", "/var/run/utc/edge.sock")
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

func resolveUTCEdgeListenPort(home string) uint16 {
	cfgPath := strings.TrimSpace(os.Getenv("MYNET_UTC_RELAY_CONFIG"))
	if cfgPath == "" && home != "" {
		cfgPath = filepath.Join(home, "conf", "utc", "edge.conf")
	}
	if cfgPath != "" {
		if raw, err := os.ReadFile(cfgPath); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				trimmed := strings.TrimSpace(line)
				if trimmed == "" || strings.HasPrefix(trimmed, "#") {
					continue
				}
				key, val, ok := strings.Cut(trimmed, "=")
				if !ok || strings.TrimSpace(key) != "listen_endpoint" {
					continue
				}
				if _, portStr, err := net.SplitHostPort(strings.Trim(strings.TrimSpace(val), "\"'")); err == nil {
					if p, err := strconv.Atoi(portStr); err == nil && p > 0 && p <= 65535 {
						return uint16(p)
					}
				}
			}
		}
	}
	if home != "" {
		statePath := filepath.Join(home, "conf", "local", "utc_relay_state.json")
		if raw, err := os.ReadFile(statePath); err == nil {
			var st struct {
				Enabled    bool   `json:"enabled"`
				ListenPort uint16 `json:"listen_port"`
			}
			if json.Unmarshal(raw, &st) == nil && st.Enabled && st.ListenPort > 0 {
				return st.ListenPort
			}
		}
	}
	return 0
}

func resolveUTCDControlSocket(home string) string {
	if s := os.Getenv("MYNET_UTC_CONTROL_SOCK"); s != "" {
		return s
	}
	var candidates []string
	if home != "" {
		candidates = append(candidates, filepath.Join(home, "var", "utc", "control.sock"))
	}
	candidates = append(candidates, "/run/utc/control.sock", "/var/run/utc/control.sock")
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}
