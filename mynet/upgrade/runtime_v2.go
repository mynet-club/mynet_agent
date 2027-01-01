package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

// RuntimeOptionsV2 configures platform service supervision and health checks.
type RuntimeOptionsV2 struct {
	Root        string
	ManagedRoot string
	Control     func(action, unit string) error
	// DNSHook supervises the detached Agent sidecar, not an OS service.
	DNSHook       func(action, executable, listen string) (string, error)
	StatusURL     string
	HTTPClient    *http.Client
	AgentTimeout  time.Duration
	DriverTimeout time.Duration
	UTCTimeout    time.Duration
	PollInterval  time.Duration
	TunReady      func() bool
	PostStartGNB  func() error
	CheckUTC      func(unit string) error
	AllowNonLinux bool
	SkipExecProbe bool
}

type systemRuntime struct {
	opts RuntimeOptionsV2
}

func NewRuntimeV2(root string, tunReady func() bool) RuntimeV2 {
	return NewRuntimeV2WithOptions(RuntimeOptionsV2{
		Root:     root,
		TunReady: tunReady,
	})
}

func NewRuntimeV2WithOptions(opts RuntimeOptionsV2) RuntimeV2 {
	if opts.ManagedRoot == "" {
		opts.ManagedRoot = defaultManagedRootV2()
	}
	if opts.Control == nil {
		opts.Control = controlV2
	}
	if opts.StatusURL == "" {
		opts.StatusURL = "http://127.0.0.1:8096/api/v1/status"
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: time.Second}
	}
	if opts.AgentTimeout <= 0 {
		opts.AgentTimeout = 90 * time.Second
	}
	if opts.DriverTimeout <= 0 {
		opts.DriverTimeout = 15 * time.Second
	}
	if opts.UTCTimeout <= 0 {
		opts.UTCTimeout = 15 * time.Second
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = 300 * time.Millisecond
	}
	return systemRuntime{opts: opts}
}

var programsV2 = map[string][]string{
	"mynet-agent":   {"mynet", "mynetd"},
	"gnb":           {"gnb", "gnb_ctl", "gnb_es", "gnb_crypto"},
	"utc-client":    {"utcd", "utc-edge"},
	"mynet-updater": {"mynet-updater"},
}

var unitsV2 = []string{"mynetd", "mynet_gnb", "utcd", "utc-edge"}
var unitPackagesV2 = []string{"mynet-agent", "gnb", "utc-client", "utc-client"}

func supportedRuntimePlatformV2() bool {
	switch runtime.GOOS {
	case "linux", "darwin", "windows":
		return true
	default:
		return false
	}
}

func (r systemRuntime) Running(names []string) ([]string, error) {
	if !r.opts.AllowNonLinux && !supportedRuntimePlatformV2() {
		return nil, nil
	}
	if r.opts.Root != r.opts.ManagedRoot {
		return nil, nil
	}
	var out []string
	for i, name := range unitsV2 {
		if !slices.Contains(names, unitPackagesV2[i]) {
			continue
		}
		err := r.opts.Control("is-active", name)
		if err == nil {
			out = append(out, name)
			continue
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) && (exit.ExitCode() == 3 || exit.ExitCode() == 4) {
			continue
		}
		if errors.Is(err, ErrUnitInactiveV2) {
			continue
		}
		return nil, fmt.Errorf("cannot inspect %s: %w", name, err)
	}
	// Stop after mynetd but before transport providers. Persist the
	// listener in the transaction so rollback can restore custom ports.
	if slices.Contains(names, "mynet-agent") && r.opts.DNSHook != nil {
		if _, err := os.Stat(filepath.Join(r.opts.Root, "active")); err == nil {
			addr, err := r.opts.DNSHook("inspect", "", "")
			if err != nil {
				return nil, err
			}
			if addr != "" {
				pos := 0
				if slices.Contains(out, "mynetd") {
					pos = 1
				}
				out = slices.Insert(out, pos, hookPrefix+addr)
			}
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	return out, nil
}

// ErrUnitInactiveV2 is returned by custom/test service control functions when a
// unit is inactive or not installed.
var ErrUnitInactiveV2 = errors.New("service unit inactive")

const hookPrefix = "dns-hook@"

func (r systemRuntime) control(action, unit string) error {
	if !strings.HasPrefix(unit, hookPrefix) {
		return r.opts.Control(action, unit)
	}
	if r.opts.Root != r.opts.ManagedRoot || r.opts.DNSHook == nil {
		return errors.New("unmanaged DNS hook")
	}
	bin := filepath.Join(r.opts.Root, "current", "bin", platformExecutableNameV2("mynet"))
	_, err := r.opts.DNSHook(action, bin, strings.TrimPrefix(unit, hookPrefix))
	return err
}

func (r systemRuntime) Stop(names []string) error {
	for _, name := range names {
		if err := r.control("stop", name); err != nil {
			return err
		}
	}
	return nil
}

// StartOnly restarts services without v2 version health checks (used when
// rolling back a failed legacy migration to pre-v2 binaries).
func (r systemRuntime) StartOnly(names []string) error {
	var firstErr error
	for i := len(names) - 1; i >= 0; i-- {
		if err := r.control("start", names[i]); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (r systemRuntime) StartAndCheck(g GenerationV2, names []string) error {
	// Start providers before consumers (reverse of stop order). Only units that
	// were active prior to the transaction are started — disabled services such
	// as utc-edge are never inadvertently enabled.
	for i := len(names) - 1; i >= 0; i-- {
		name := names[i]
		if err := r.control("start", name); err != nil {
			return err
		}
		if strings.HasPrefix(name, hookPrefix) {
			continue
		} // synchronous readiness probe in DNSHook
		timeout := r.opts.AgentTimeout
		switch name {
		case "mynet_gnb":
			timeout = r.opts.DriverTimeout
		case "utcd", "utc-edge":
			timeout = r.opts.UTCTimeout
		}
		end := time.Now().Add(timeout)
		routesReplayed := false
		for {
			ready := r.opts.Control("is-active", name) == nil
			if ready && name == "mynetd" {
				ready = r.checkAgentHealthy(g)
			}
			if ready && name == "mynet_gnb" {
				if !routesReplayed && r.opts.PostStartGNB != nil {
					if err := r.opts.PostStartGNB(); err == nil {
						routesReplayed = true
					} else {
						ready = false
					}
				}
				if ready && r.opts.TunReady != nil {
					ready = r.opts.TunReady()
				}
			}
			if ready && (name == "utcd" || name == "utc-edge") && r.opts.CheckUTC != nil {
				ready = r.opts.CheckUTC(name) == nil
			}
			if ready {
				break
			}
			if time.Now().After(end) {
				return fmt.Errorf("%s health check failed", name)
			}
			time.Sleep(r.opts.PollInterval)
		}
	}
	return nil
}

func (r systemRuntime) checkAgentHealthy(g GenerationV2) bool {
	res, err := r.opts.HTTPClient.Get(r.opts.StatusURL)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return false
	}
	var status struct {
		Data struct {
			Daemon  string `json:"daemon"`
			Version string `json:"version"`
		} `json:"data"`
	}
	if err := json.NewDecoder(res.Body).Decode(&status); err != nil {
		return false
	}
	return status.Data.Daemon == "mynetd" &&
		strings.TrimPrefix(status.Data.Version, "v") == strings.TrimPrefix(g.Packages["mynet-agent"].Version, "v")
}

func (r systemRuntime) Preflight(g GenerationV2, changed []string) error {
	if !r.opts.AllowNonLinux && !supportedRuntimePlatformV2() {
		return errors.New("native updater integration required for this platform")
	}
	for _, p := range []string{"mynet-agent", "gnb", "mynet-updater"} {
		if _, ok := g.Packages[p]; !ok {
			return fmt.Errorf("missing core component %s", p)
		}
	}
	for name, rel := range g.Packages {
		if _, ok := programsV2[name]; !ok && name != "mynet-gui" && name != "mynet-desktop" && name != "mynet-tray" {
			return fmt.Errorf("unsupported package %s", name)
		}
		releaseDir := ReleaseDirV2(r.opts.Root, name, rel.BuildID)
		for _, prog := range programsV2[name] {
			exeName := platformExecutableNameV2(prog)
			src := filepath.Join(releaseDir, "bin", exeName)
			info, err := os.Stat(src)
			if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm()&0111 == 0) {
				return fmt.Errorf("missing executable %s", exeName)
			}
			if slices.Contains(changed, name) && !r.opts.SkipExecProbe {
				flag := map[string]string{
					"gnb":           "--help",
					"mynet":         "version",
					"mynetd":        "--version",
					"mynet-updater": "--version",
					"utcd":          "--help",
					"utc-edge":      "--help",
				}[prog]
				if flag != "" {
					ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					err = exec.CommandContext(ctx, src, flag).Run()
					cancel()
					if err != nil {
						return fmt.Errorf("preflight %s: %w", prog, err)
					}
				}
			}
			if err = installEntryV2(r.opts.Root, g.ID, prog, src); err != nil {
				return err
			}
		}
		if err := stageExtraPackageAssetsV2(r.opts.Root, g.ID, name, releaseDir); err != nil {
			return err
		}
	}
	return nil
}
