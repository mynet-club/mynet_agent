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

type systemRuntime struct {
	root     string
	tunReady func() bool
}

func NewRuntimeV2(root string, tunReady func() bool) RuntimeV2 { return systemRuntime{root, tunReady} }

var programsV2 = map[string][]string{"mynet-agent": {"mynet", "mynetd"}, "gnb": {"gnb", "gnb_ctl", "gnb_es", "gnb_crypto"}, "utc-client": {"utcd", "utc-edge"}, "mynet-updater": {"mynet-updater"}}
var unitsV2 = []string{"mynetd", "mynet_gnb", "utcd", "utc-edge"}

func controlV2(action, unit string) error {
	if !slices.Contains(unitsV2, unit) {
		return errors.New("unknown service")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "/usr/bin/systemctl", action, unit+".service").Run()
}
func (r systemRuntime) Running(names []string) ([]string, error) {
	if r.root != "/opt/mynet" || runtime.GOOS != "linux" {
		return nil, nil
	}
	var out []string
	for i, name := range unitsV2 {
		if !slices.Contains(names, []string{"mynet-agent", "gnb", "utc-client", "utc-client"}[i]) {
			continue
		}
		err := controlV2("is-active", name)
		if err == nil {
			out = append(out, name)
			continue
		}
		var exit *exec.ExitError
		if !errors.As(err, &exit) || (exit.ExitCode() != 3 && exit.ExitCode() != 4) {
			return nil, fmt.Errorf("cannot inspect %s: %w", name, err)
		}
	}
	return out, nil
}
func (r systemRuntime) Stop(names []string) error {
	for _, name := range names {
		if err := controlV2("stop", name); err != nil {
			return err
		}
	}
	return nil
}
func (r systemRuntime) StartAndCheck(g GenerationV2, names []string) error {
	for i := len(names) - 1; i >= 0; i-- {
		name := names[i]
		if err := controlV2("start", name); err != nil {
			return err
		}
		end := time.Now().Add(20 * time.Second)
		for {
			ready := controlV2("is-active", name) == nil
			if ready && name == "mynetd" {
				res, err := (&http.Client{Timeout: time.Second}).Get("http://127.0.0.1:8096/api/v1/status")
				ready = err == nil
				if err == nil {
					var status struct {
						Data struct{ Daemon, Version string }
					}
					ready = res.StatusCode == 200 && json.NewDecoder(res.Body).Decode(&status) == nil && status.Data.Daemon == "mynetd" && strings.TrimPrefix(status.Data.Version, "v") == g.Packages["mynet-agent"].Version
					res.Body.Close()
				}
			}
			if ready && name == "mynet_gnb" && r.tunReady != nil {
				ready = r.tunReady()
			}
			if ready {
				break
			}
			if time.Now().After(end) {
				return fmt.Errorf("%s health check failed", name)
			}
			time.Sleep(300 * time.Millisecond)
		}
	}
	return nil
}
func (r systemRuntime) Preflight(g GenerationV2, changed []string) error {
	if runtime.GOOS != "linux" {
		return errors.New("native updater integration required for this platform")
	}
	for _, p := range []string{"mynet-agent", "gnb", "mynet-updater"} {
		if _, ok := g.Packages[p]; !ok {
			return fmt.Errorf("missing CLI component %s", p)
		}
	}
	if _, err := os.Stat(filepath.Join(r.root, "active")); err == nil && slices.Contains(changed, "mynet-updater") {
		return errors.New("updater replacement requires bootstrap installer")
	}
	for name, rel := range g.Packages {
		if _, ok := programsV2[name]; !ok && name != "mynet-gui" {
			return fmt.Errorf("unsupported Linux package %s", name)
		}
		for _, prog := range programsV2[name] {
			src := filepath.Join(ReleaseDirV2(r.root, name, rel.BuildID), "bin", prog)
			info, err := os.Stat(src)
			if err != nil || info.Mode().Perm()&0111 == 0 {
				return fmt.Errorf("missing executable %s", prog)
			}
			if slices.Contains(changed, name) {
				flag := map[string]string{"gnb": "--help", "mynet": "version", "mynetd": "--version", "mynet-updater": "--version", "utcd": "--version"}[prog]
				if flag != "" {
					ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					err = exec.CommandContext(ctx, src, flag).Run()
					cancel()
					if err != nil {
						return fmt.Errorf("preflight %s: %w", prog, err)
					}
				}
			}
			bin := filepath.Join(r.root, "generations", g.ID, "bin")
			if err = os.MkdirAll(bin, 0755); err != nil {
				return err
			}
			link := filepath.Join(bin, prog)
			if old, err := os.Readlink(link); err != nil || old != src {
				if err = os.Symlink(src, link); err != nil {
					return err
				}
			}
			entry := filepath.Join(r.root, "bin", prog)
			if prog == "mynet-updater" {
				if _, err = os.Stat(entry); errors.Is(err, os.ErrNotExist) {
					data, err := os.ReadFile(src)
					if err != nil {
						return err
					}
					if err = putAtomicV2(entry, data, 0755); err != nil {
						return err
					}
				}
				continue
			}
			// All launchers resolve exactly one active pointer, including after rollback.
			script := "#!/bin/sh\nset -eu\nexport MYNET_INSTALL_ROOT='" + strings.ReplaceAll(r.root, "'", "'\\''") + "'\ngen=$(cat \"$MYNET_INSTALL_ROOT/active\")\nbin=\"$MYNET_INSTALL_ROOT/generations/$gen/bin\"\nexport MYNET_PREFIX=\"$MYNET_INSTALL_ROOT\" MYNET_BIN=\"$MYNET_INSTALL_ROOT/bin/mynet\"\nexport PATH=\"$bin:$PATH\"\nexec \"$bin/" + prog + "\" \"$@\"\n"
			existing, err := os.ReadFile(entry)
			if err == nil && string(existing) != script {
				return fmt.Errorf("legacy executable requires migration: %s", entry)
			}
			if errors.Is(err, os.ErrNotExist) {
				if err = putAtomicV2(entry, []byte(script), 0755); err != nil {
					return err
				}
			} else if err != nil {
				return err
			}
		}
	}
	return nil
}
