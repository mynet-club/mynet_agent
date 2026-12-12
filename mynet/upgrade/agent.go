package upgrade

import (
	"context"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/shared/utils"
)

// AgentProduct reads Go's build settings without starting a daemon.
func AgentProduct(bin string) (string, error) {
	info, err := buildinfo.ReadFile(bin)
	if err != nil {
		return "", err
	}
	for _, s := range info.Settings {
		if s.Key == "-tags" {
			for _, tag := range strings.Split(s.Value, ",") {
				if tag == "embed" {
					return "mynet_lite", nil
				}
			}
		}
	}
	return "mynet_agent", nil
}

func InstalledAgentProduct() (string, error) {
	dir, err := currentBinDir()
	if err != nil {
		return "", err
	}
	name := "mynetd"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	product, err := AgentProduct(filepath.Join(dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return "mynet_agent", nil
	}
	return product, err
}

func checkPair(dir, version string) error {
	for _, name := range agentBinaryNames {
		arg := "version"
		if name == "mynetd" {
			arg = "--version"
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		out, err := exec.CommandContext(ctx, filepath.Join(dir, agentName(name)), arg).Output()
		cancel()
		if err != nil {
			return fmt.Errorf("%s probe: %w", name, err)
		}
		fields := strings.Fields(string(out))
		if name == "mynetd" && len(fields) > 0 && fields[0] == "mynetd" {
			fields = fields[1:]
		}
		if len(fields) == 0 || !sameVersion(fields[0], version) {
			return fmt.Errorf("%s version mismatch, expected %s", name, version)
		}
	}
	return nil
}
func sameVersion(a, b string) bool {
	return b != "" && strings.TrimPrefix(a, "v") == strings.TrimPrefix(b, "v")
}

func agentName(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}
func agentFiles() []string { return []string{agentName("mynet"), agentName("mynetd")} }

// queueAgent leaves the installed pair untouched. Only the detached, old CLI copy
// owns stop/start and commit. Neither a daemon restart nor its grace timer commits it.
func queueAgent(src, bin, state, from, to string) error {
	switch runtime.GOOS {
	case "windows":
	case "linux":
		if _, err := os.Stat("/run/systemd/system"); err != nil {
			return fmt.Errorf("Agent update requires systemd: %w", err)
		}
	case "darwin":
		if _, err := os.Stat("/Library/LaunchDaemons/" + utils.LaunchdLabelMynetd + ".plist"); err != nil {
			return err
		}
	default:
		return fmt.Errorf("no managed Agent switch for %s", runtime.GOOS)
	}
	old, err := AgentProduct(filepath.Join(bin, agentName("mynetd")))
	if err != nil {
		return err
	}
	next, err := AgentProduct(filepath.Join(src, agentName("mynetd")))
	if err != nil {
		return err
	}
	if old != next {
		return fmt.Errorf("Agent variant change refused: %s -> %s", old, next)
	}
	stage, err := os.MkdirTemp(bin, ".mynet-apply-")
	if err != nil {
		return err
	}
	queued := false
	defer func() {
		if !queued {
			os.RemoveAll(stage)
		}
	}()
	for _, name := range agentFiles() {
		if err := copyFileAtomic(filepath.Join(src, name), filepath.Join(stage, name), 0755); err != nil {
			return err
		}
	}
	if err := checkPair(stage, to); err != nil {
		return err
	}
	helper := filepath.Join(stage, agentName("executor"))
	if err := copyFileAtomic(filepath.Join(bin, agentName("mynet")), helper, 0755); err != nil {
		return err
	}
	_, err = BeginPending(state, PendingUpgrade{Component: ComponentMynet, BinDir: bin, Files: agentFiles(), FromVersion: from, ToVersion: to, Managed: true, Stage: stage})
	if err != nil {
		return err
	}
	args := []string{helper, "upgrade-apply", state}
	err = launchApply(stage, args)
	if err != nil {
		_, cleanup := commitPending(state, true)
		return errors.Join(err, cleanup)
	}
	queued = true
	return nil
}

type agentOps struct {
	service func(bool) error
	health  func(string) error
}

// The helper runs outside mynetd's service group, even if the new daemon cannot start.
func ApplyAgent(state string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	stage := filepath.Dir(exe)
	if filepath.Base(exe) != agentName("executor") || !strings.HasPrefix(filepath.Base(stage), ".mynet-apply-") {
		return fmt.Errorf("internal command requires staged executor")
	}
	// Let the parent CLI return its queued result to MCP and release the file lock.
	time.Sleep(time.Second)
	unlock, err := LockUpdates(state)
	for i := 0; err != nil && i < 50; i++ {
		time.Sleep(100 * time.Millisecond)
		unlock, err = LockUpdates(state)
	}
	if err != nil {
		return err
	}
	defer unlock()
	p, err := LoadPending(state)
	if err != nil {
		return err
	}
	if p == nil || !p.Managed || p.Stage != stage || p.BinDir != filepath.Dir(stage) || p.Component != ComponentMynet {
		return fmt.Errorf("no matching Agent transaction")
	}
	defer cleanupStage(stage)
	err = applyPair(state, p, agentOps{agentService, waitAgent})
	rec := LoadStatus(state)
	rec.LastResult = "committed"
	rec.LastError = ""
	if err != nil {
		rec.LastResult = "apply_failed"
		if errors.Is(err, errRolledBack) {
			rec.LastResult = "rolled_back"
			rec.AvailableVersion = ""
			rec.CurrentVersion = p.FromVersion
		}
		rec.LastError = err.Error()
	} else {
		if rec.Components == nil {
			rec.Components = map[string]string{}
		}
		rec.Components[string(ComponentMynet)] = p.ToVersion
		rec.CurrentVersion = p.ToVersion
		rec.AvailableVersion = ""
	}
	return errors.Join(err, SaveStatus(state, rec))
}

var errRolledBack = errors.New("Agent files restored and previous service start requested")

func applyPair(state string, p *PendingUpgrade, ops agentOps) error {
	if err := ops.service(false); err != nil {
		// A timed-out stop may already have taken effect. The old pair is still installed.
		restart := ops.service(true)
		_, cleanup := commitPending(state, true)
		return errors.Join(err, restart, cleanup)
	}
	install := func() error {
		for _, name := range agentFiles() {
			if err := replaceSingleFileSafe(filepath.Join(p.Stage, name), filepath.Join(p.BinDir, name)); err != nil {
				return err
			}
		}
		if err := checkPair(p.BinDir, p.ToVersion); err != nil {
			return err
		}
		if err := ops.service(true); err != nil {
			return err
		}
		return ops.health(p.ToVersion)
	}
	if err := install(); err != nil {
		_ = ops.service(false)
		restore := RollbackPending(state, err.Error())
		if restore != nil {
			return errors.Join(err, fmt.Errorf("rollback incomplete: %w", restore))
		}
		if restart := ops.service(true); restart != nil {
			return errors.Join(err, fmt.Errorf("old service start failed: %w", restart))
		}
		return errors.Join(err, errRolledBack)
	}
	_, err := commitPending(state, true)
	return err
}

func waitAgent(version string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	var since time.Time
	var last error
	for {
		if err := probeAgent(ctx, "http://127.0.0.1:8096", version); err != nil {
			since = time.Time{}
			last = err
		} else if since.IsZero() {
			since = time.Now()
		} else if time.Since(since) >= 15*time.Second {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("Agent health timeout: %v", last)
		case <-time.After(time.Second):
		}
	}
}

func probeAgent(ctx context.Context, base, version string) error {
	client := http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	fetch := func(path, body string, dst any) error {
		method := http.MethodGet
		if body != "" {
			method = http.MethodPost
		}
		req, err := http.NewRequestWithContext(ctx, method, base+path, strings.NewReader(body))
		if err != nil {
			return err
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("%s: HTTP %d", path, resp.StatusCode)
		}
		return json.NewDecoder(resp.Body).Decode(dst)
	}
	var api struct {
		Success bool
		Data    StatusRecord
	}
	if err := fetch("/api/v1/upgrade/status", "", &api); err != nil {
		return err
	}
	if !api.Success || !sameVersion(api.Data.CurrentVersion, version) {
		return fmt.Errorf("Local API version mismatch")
	}
	var catalog struct {
		Result struct{ Tools []struct{ Name string } }
	}
	if err := fetch("/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`, &catalog); err != nil {
		return err
	}
	present := map[string]bool{}
	for _, tool := range catalog.Result.Tools {
		present[tool.Name] = true
	}
	for _, name := range []string{"get_upgrade_status", "check_upgrade", "set_upgrade_config", "run_upgrade"} {
		if !present[name] {
			return fmt.Errorf("MCP missing %s", name)
		}
	}
	var envelope struct {
		Result struct {
			IsError bool
			Content []struct{ Text string }
		}
	}
	if err := fetch("/mcp", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_upgrade_status","arguments":{}}}`, &envelope); err != nil {
		return err
	}
	var status StatusRecord
	if envelope.Result.IsError || len(envelope.Result.Content) == 0 || json.Unmarshal([]byte(envelope.Result.Content[0].Text), &status) != nil || !sameVersion(status.CurrentVersion, version) {
		return fmt.Errorf("MCP get_upgrade_status failed")
	}
	return nil
}
