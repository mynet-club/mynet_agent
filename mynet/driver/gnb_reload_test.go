//go:build (linux && !android) || (darwin && !ios)

package driver

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/driver/gnbmap"
	"golang.org/x/sys/unix"
)

func TestNativeGNBReload(t *testing.T) { testDaemonReload(t, os.Getenv("MYNET_TEST_GNB_DIR"), false) }
func TestLegacyGNBReload(t *testing.T) {
	testDaemonReload(t, os.Getenv("MYNET_TEST_LEGACY_GNB_DIR"), true)
}
func testDaemonReload(t *testing.T, bin string, legacy bool) {
	if bin == "" {
		t.Skip("requires disposable GNB build")
	}
	t.Setenv("MYNET_HOME", t.TempDir())
	dir, e := os.MkdirTemp("", "hup")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	path := func(f string) string { return filepath.Join(dir, f) }
	write := func(f, s string) {
		if e := os.WriteFile(path(f), []byte(s), 0600); e != nil {
			t.Fatal(e)
		}
	}
	for _, s := range []string{"security", "ed25519"} {
		if e := os.Mkdir(path(s), 0700); e != nil {
			t.Fatal(e)
		}
	}
	for i, p := range []string{"security/1.public", "ed25519/2.public"} {
		if e := exec.Command(filepath.Join(bin, "gnb_crypto"), "-c", "-p", path(fmt.Sprintf("security/%d.private", i+1)), "-k", path(p)).Run(); e != nil {
			t.Fatal(e)
		}
	}
	l, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := l.LocalAddr().String()
	l.Close()
	write("node.conf", fmt.Sprintf(`nodeid 1
safe-index on
listen %s
ipv4-only on
multi-socket off
set-tun off
daemon on
index-service-worker auto
index-worker off
node-worker off
node-detect-worker off
file-log-level 0
ctl-block %s
pid-file %s
`, addr, path("gnb.map"), path("gnb.pid")))
	const self = "1|10.42.0.1|255.255.255.0\n"
	write("route.conf", self)
	write("address.conf", "")
	d := NewGNBDriver(1)
	d.ConfDir = dir
	d.Binary = filepath.Join(bin, "gnb")
	d.ServiceUnit = ""
	if e := exec.Command(d.Binary, "-c", dir).Run(); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 50 && !d.runningMap(path("gnb.map")); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	pid, e := d.readPidFile()
	if e != nil || pid <= 1 {
		t.Fatalf("pid: %v", e)
	}
	defer func() {
		unix.Kill(pid, unix.SIGTERM)
		for i := 0; i < 50 && unix.Kill(pid, 0) == nil; i++ {
			time.Sleep(100 * time.Millisecond)
		}
	}()
	if legacy {
		if d.canSignalReload() {
			t.Fatal("unexpected native reload")
		}
		if handled, err := d.signalReload(); handled || err != nil {
			t.Fatalf("legacy fallback unavailable: %v", err)
		}
		return
	}
	if !d.canSignalReload() {
		_, e := gnbmap.Read(path("gnb.map"))
		p, err := d.reloadPID()
		t.Fatalf("map=%v running=%v hup=%v target=%d err=%v", e, d.runningMap(path("gnb.map")), catchesHUP(pid), p, err)
	}
	write("gnb.pid", "1")
	if _, err := d.reloadPID(); err == nil {
		t.Fatal("accepted wrong owner")
	}
	write("gnb.pid", fmt.Sprint(pid))
	for i, r := range []string{self + "2|10.42.0.2|255.255.255.0\n", self} {
		write("route.conf", r)
		if e := d.Reload(); e != nil {
			t.Fatal(e)
		}
		snap, e := gnbmap.Read(path("gnb.map"))
		current, _ := d.readPidFile()
		if e != nil || current != pid || len(snap.Nodes) != 2-i || (i == 0 && snap.Nodes[1].ID != 2) {
			t.Fatalf("pid unchanged=%v nodes=%d err=%v", current == pid, len(snap.Nodes), e)
		}
	}
}
