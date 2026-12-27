//go:build linux || darwin

package mobilebridge

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mynet-club/mynet_agent/mynet/driver"
)

func TestMobileLaunchRefusesDowngrade(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	dir := filepath.Join(home, "conf", "online", "42")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var u UTC
	check := func(want int, history bool) {
		t.Helper()
		for _, android := range []bool{true, false} {
			for _, capable := range []bool{true, false} {
				path := []byte{1}
				code, gen, h := u.Prepare(dir, "boot", false, capable, android, path)
				if code != want || gen != 0 || h != history || path[0] != 0 {
					t.Fatalf("code=%d gen=%d history=%v", code, gen, h)
				}
			}
		}
	}
	check(0, false)
	d := driver.GNBDriver{ConfDir: dir}
	if err := d.MarkUTCManaged(); err != nil {
		t.Fatal(err)
	}
	check(-1, true)
	if state, _ := u.Tick(42, true); state != -1 {
		t.Fatal("unknown generation accepted")
	}
}
