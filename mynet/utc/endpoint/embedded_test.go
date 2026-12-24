//go:build linux || darwin

package endpoint

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEmbeddedLifecycle(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("MYNET_HOME", root)
	dir := filepath.Join(root, "conf", "online", "42")
	state := EmbeddedStateDir(dir, "tenant")
	if state == EmbeddedStateDir(dir, "other") {
		t.Fatal("tenant collision")
	}
	if err := os.MkdirAll(filepath.Join(dir, "utc"), 0700); err != nil {
		t.Fatal(err)
	}
	pair := filepath.Join(state, "pairs", "8-a")
	if err := os.MkdirAll(pair, 0700); err != nil {
		t.Fatal(err)
	}
	boot := strings.Repeat("a", 32)
	pid := os.Getpid()
	now := uint64(time.Now().Unix())
	put := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put("utc/utcd.conf", "config_version=3\nstate_dir="+state+"\npeer.one.transport_id=7\npeer.one.udp_bind=127.0.0.1:19001\n")
	put("utc.status", fmt.Sprintf("status-v1 none none 42 %s 0 %d NEVER_ENABLED %d\n", boot, now, pid))
	bridge := filepath.Join(pair, "bridge.status")
	writeBridgeStatus(t, bridge, 1, 8, 3, now+90, now, pid)
	session, err := PrepareEmbedded(dir, "tenant", boot)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Stop()
	if other, e := PrepareEmbedded(dir, "tenant", boot); e == nil {
		other.Stop()
		t.Fatal("duplicate writer")
	}
	if _, err = os.Stat(bridge); !os.IsNotExist(err) {
		t.Fatal("stale same-PID bridge")
	}
	lease := func(exp uint64) {
		for _, name := range []string{"lease-a-to-b.json", "lease-b-to-a.json"} {
			if err := os.WriteFile(filepath.Join(pair, name), []byte(fmt.Sprintf(`{"pair_id":8,"pair_gen":3,"expires_at":%d,"manifest":"%s","source_transport_id":"42","target_peer_id":7}`, exp, strings.Repeat("b", 64))), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	lease(now + 90)
	denied := func() {
		t.Helper()
		if ready, e := session.Tick(true); ready || e == nil {
			t.Fatal("expected denial")
		}
	}
	denied()
	writeBridgeStatus(t, bridge, 1, 8, 2, now+90, now, pid)
	denied()
	writeBridgeStatus(t, bridge, 1, 8, 3, now+90, session.started, pid)
	if ready, e := session.Tick(true); ready || e != nil {
		t.Fatalf("before ACK %v %v", ready, e)
	}
	put("utc.identity", fmt.Sprintf("identity-v1 42 %s %d\n", boot, pid))
	manifest := strings.Repeat("b", 64)
	ack := fmt.Sprintf("status-v1 mynet-prod node-42 42 %s 2 %d APPLIED %d\npolicy 7 8 3 1 %d 4 7f000001000000000000000000000000 19001 0 %s\npeer 7 8 3 APPLIED POLICY_LOADED %s y\n", boot, now, pid, now+90, manifest, manifest)
	put("utc.status", strings.Replace(ack, "19001", "19002", 1))
	denied()
	put("utc.status", ack)
	if ready, e := session.Tick(true); !ready || e != nil {
		t.Fatalf("after ACK %v %v", ready, e)
	}
	if ready, _ := session.Tick(false); ready {
		t.Fatal("dead host")
	}
	lease(now)
	denied()
	lease(now + 90)
	writeBridgeStatus(t, bridge, 0, 8, 3, now+90, now, pid)
	denied()
	raw, _ := os.ReadFile(filepath.Join(dir, "utc.conf"))
	if !strings.Contains(string(raw), "peer 7 8 3 2 ") {
		t.Fatal("lost export policy")
	}
	writeBridgeStatus(t, bridge, 1, 8, 3, now+90, session.started, pid)
	session.boot = strings.Repeat("c", 32)
	denied()
	session.boot = boot
	lease(now + 180)
	writeBridgeStatus(t, bridge, 1, 8, 3, now+180, session.started, pid)
	if ready, e := session.Tick(true); ready || e != nil {
		t.Fatalf("renewal without ACK %v %v", ready, e)
	}
	session.pendingSince = time.Now().Add(-6 * time.Second)
	denied()
	renewed := strings.Replace(ack, boot+" 2 ", boot+" 3 ", 1)
	renewed = strings.Replace(renewed, fmt.Sprint(now+90), fmt.Sprint(now+180), 1)
	put("utc.status", renewed)
	if ready, e := session.Tick(true); !ready || e != nil {
		t.Fatalf("renewal ACK %v %v", ready, e)
	}
	session.Stop()
	session.Stop()
	denied()
	next, e := PrepareEmbedded(dir, "tenant", boot)
	if e != nil {
		t.Fatal(e)
	}
	defer next.Stop()
	put("utc.status", fmt.Sprintf("status-v1 none none 42 %s 0 %d NEVER_ENABLED %d\n", boot, now, pid))
	if e := os.Remove(filepath.Join(dir, "utc.conf")); e != nil {
		t.Fatal(e)
	}
	writeBridgeStatus(t, bridge, 1, 8, 3, now+180, next.started, pid)
	if ready, e := next.Tick(true); ready || e == nil {
		t.Fatal("history lost")
	}
	if _, e := os.Stat(filepath.Join(dir, "utc.conf")); !os.IsNotExist(e) {
		t.Fatal("rebuilt generation one")
	}

}

func TestEmbeddedNodeIsolation(t *testing.T) {
	home := t.TempDir()
	node := filepath.Join(home, "node")
	if err := EnsureEmbeddedDir(home, filepath.Join(node, "utc")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(node, filepath.Join(home, "alias")); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{filepath.Join(home, "alias", "utc"), home + "-other", node + "/../other"} {
		if EnsureEmbeddedDir(home, dir) == nil {
			t.Fatal("unsafe path accepted")
		}
	}
	if err := os.WriteFile(filepath.Join(node, "node.conf"), []byte("listen 9016\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := NodeUDPTarget(node); err != nil || got != "127.0.0.1:9016" {
		t.Fatalf("%v %v", got, err)
	}
	conf := filepath.Join(node, "utc", "utcd.conf")
	if err := os.WriteFile(filepath.Join(node, "utc", "paused"), []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if EmbeddedEnabled(home, conf) {
		t.Fatal("paused node enabled")
	}
}
