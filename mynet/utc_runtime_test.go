//go:build linux || darwin

package mynet

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/driver"
	"github.com/mynet-club/mynet_agent/mynet/utc/endpoint"
	"github.com/mynet-club/mynet_agent/mynet/utc/session"
	"github.com/mynet-club/mynet_agent/shared/domain"
)

func runtimeFixture(t *testing.T) (string, string, func(string, string, string, string)) {
	t.Helper()
	home, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	t.Setenv("MYNET_HOME", home)
	dir := filepath.Join(home, "conf", "online", "42")
	if e = os.MkdirAll(filepath.Join(dir, "utc"), 0700); e != nil {
		t.Fatal(e)
	}
	change := func(account, tenant, node, token string) {
		t.Helper()
		mode, e := domain.NewModeFile(domain.ModeOnline, domain.ActiveTarget{TenantID: tenant, NodeID: node})
		if e != nil {
			t.Fatal(e)
		}
		b, e := domain.EncodePretty(mode)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(home, "conf", "mode.json"), b, 0600); e != nil {
			t.Fatal(e)
		}
		if e = SaveCredential(&Credential{UserID: account, TenantID: tenant, Token: token}); e != nil {
			t.Fatal(e)
		}
	}
	change("a", "tenant", "42", "fixture")
	return dir, strings.Repeat("a", 32), change
}
func writeRuntimeConfig(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "utc", "utcd.conf")
	data := "config_version=3\nstate_dir=" + endpoint.EmbeddedStateDir(dir, "tenant") + "\npeer.one.transport_id=7\npeer.one.udp_bind=127.0.0.1:19001\n"
	if e := os.WriteFile(path, []byte(data), 0600); e != nil {
		t.Fatal(e)
	}
	return path
}
func TestEmbeddedRuntimeLaunch(t *testing.T) {
	dir, boot, _ := runtimeFixture(t)
	var r EmbeddedRuntime
	if p, e := r.Prepare(dir, boot, false, false); e != nil || p.Generation != 0 || p.ConfigPath != "" {
		t.Fatal(p, e)
	}
	reject := func(managed, capable bool) {
		t.Helper()
		if p, e := r.Prepare(dir, boot, managed, capable); e == nil || p.Generation != 0 || p.ConfigPath != "" {
			t.Fatal("unsafe launch", p, e)
		}
	}
	reject(true, true)
	path := writeRuntimeConfig(t, dir)
	reject(false, false)
	if e := os.WriteFile(filepath.Join(dir, "utc", "paused"), []byte("1"), 0600); e != nil {
		t.Fatal(e)
	}
	reject(false, true)
	if e := os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("missing", path); e != nil {
		t.Fatal(e)
	}
	reject(false, true)
	if e := os.Remove(path); e != nil {
		t.Fatal(e)
	}
	d := driver.GNBDriver{ConfDir: dir}
	if e := d.MarkUTCManaged(); e != nil {
		t.Fatal(e)
	}
	reject(false, true)
	reject(true, false)
	reject(true, true)
}

func TestEmbeddedRuntimeScope(t *testing.T) {
	for _, kind := range []string{"account", "tenant", "node", "logout", "directory", "local-id"} {
		t.Run(kind, func(t *testing.T) {
			dir, boot, change := runtimeFixture(t)
			path := writeRuntimeConfig(t, dir)
			var r EmbeddedRuntime
			p, e := r.Prepare(dir, boot, false, true)
			if e != nil || p.Generation == 0 || p.ConfigPath != path {
				t.Fatal(p, e)
			}
			defer r.Stop(p.Generation)
			put := func(id int) {
				status := fmt.Sprintf("status-v1 none none %d %s 0 %d NEVER_ENABLED %d\n", id, boot, time.Now().Unix(), os.Getpid())
				if e := os.WriteFile(filepath.Join(dir, "utc.status"), []byte(status), 0600); e != nil {
					t.Fatal(e)
				}
			}
			put(42)
			change("a", "tenant", "42", "rotated")
			if got := r.Tick(p.Generation, true); got.State != session.Waiting || got.Stage != 3 {
				t.Fatal("expected lease wait", got)
			}
			switch kind {
			case "account":
				change("b", "tenant", "42", "fixture")
			case "tenant":
				change("a", "other", "42", "fixture")
			case "node":
				change("a", "tenant", "43", "fixture")
			case "logout":
				if e := os.Remove(credentialPath()); e != nil {
					t.Fatal(e)
				}
			case "directory":
				if e := os.Rename(dir, dir+".old"); e != nil {
					t.Fatal(e)
				}
				if e := os.MkdirAll(filepath.Join(dir, "utc"), 0700); e != nil {
					t.Fatal(e)
				}
				writeRuntimeConfig(t, dir)
				put(42)
			case "local-id":
				put(43)
			}
			if got := r.Tick(p.Generation, true); got.State != session.Rejected {
				t.Fatal("unsafe tick", got)
			}
			change("a", "tenant", "42", "fixture")
			put(42)
			if got := r.Tick(p.Generation, true); got.State != session.Rejected {
				t.Fatal("revived stale session", got)
			}
			if _, e := os.Stat(filepath.Join(dir, "utc.conf")); !os.IsNotExist(e) {
				t.Fatal("unexpected projection")
			}
		})
	}
}

func TestAndroidExplicitPause(t *testing.T) {
	dir, boot, change := runtimeFixture(t)
	path := writeRuntimeConfig(t, dir)
	d := driver.GNBDriver{ConfDir: dir}
	if err := d.MarkUTCManaged(); err != nil {
		t.Fatal(err)
	}
	var r EmbeddedRuntime
	marker := filepath.Join(dir, "utc", "paused")
	check := func(ok bool) {
		t.Helper()
		p, e := r.PrepareAndroid(dir, boot, true, true)
		if p.Generation != 0 {
			r.Stop(p.Generation)
			t.Fatal("unexpected daemon")
		}
		if (e == nil) != ok || p.Paused != ok || !p.History || p.ConfigPath != "" {
			t.Fatal(p, e)
		}
	}
	for _, v := range []string{"", "1", "0\n", "1\n"} {
		if e := os.WriteFile(marker, []byte(v), 0600); e != nil {
			t.Fatal(e)
		}
		check(v == "1\n")
	}
	if _, e := r.Prepare(dir, boot, true, true); e == nil {
		t.Fatal("other hosts must not opt in")
	}
	if _, e := r.PrepareAndroid(dir, boot, false, true); e == nil {
		t.Fatal("ignored managed history")
	}
	if e := os.Remove(marker); e != nil {
		t.Fatal(e)
	}
	p, e := r.PrepareAndroid(dir, boot, true, true)
	if e != nil || p.Generation == 0 || p.Paused {
		t.Fatal(p, e)
	}
	r.Stop(p.Generation)
	if e := os.Symlink(path, marker); e != nil {
		t.Fatal(e)
	}
	check(false)
	if e := os.Remove(marker); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(marker, []byte("1\n"), 0600); e != nil {
		t.Fatal(e)
	}
	change("a", "other", "42", "fixture")
	check(false)
}
