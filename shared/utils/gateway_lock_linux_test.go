//go:build linux && !android

package utils

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestLegacyGatewayLease(t *testing.T) {
	for _, s := range []string{`{"Version":1,"Revision":2}`, `{"Version":1,"Trial":{"phase":"pending"}}`, `{}`, `bad`} {
		if !legacyGatewayBlocked([]byte(s)) {
			t.Fatal(s)
		}
	}
	if legacyGatewayBlocked([]byte(`{"Version":1,"Revision":0,"Trial":null}`)) {
		t.Fatal("legacy write blocked after revert")
	}
	p := filepath.Join(t.TempDir(), "lock")
	a, e := os.Create(p)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	b, e := os.Open(p)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	if e = syscall.Flock(int(a.Fd()), syscall.LOCK_SH); e != nil {
		t.Fatal(e)
	}
	if e = syscall.Flock(int(b.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); !errors.Is(e, syscall.EWOULDBLOCK) {
		t.Fatal(e)
	}
}

func TestLegacyGatewayConcurrentWrites(t *testing.T) {
	home := t.TempDir()
	t.Setenv(envHome, home)
	t.Setenv(envRunRoot, filepath.Join(home, "run"))
	t.Setenv(envConfigHome, home)
	if e := os.MkdirAll(filepath.Dir(ModeFilePath()), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(ModeFilePath(), []byte(`{"mode":"local","active":{"node_id":"123"}}`), 0600); e != nil {
		t.Fatal(e)
	}
	release, e := BeginLegacyGatewayWrite()
	if e != nil {
		t.Fatal(e)
	}
	if r, e := BeginLegacyGatewayWrite(); e == nil {
		r()
		t.Fatal("overlap")
	}
	child, e := BeginLegacyGatewayAction("apply")
	if e != nil {
		t.Fatal(e)
	}
	release()
	f, e := os.Open(filepath.Join(RunRoot(), "smart-gateway.lock"))
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); !errors.Is(e, syscall.EWOULDBLOCK) {
		t.Fatal("child lost shared lease", e)
	}
	child()
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		t.Fatal(e)
	}
	if r, e := BeginLegacyGatewayWrite(); e == nil {
		r()
		t.Fatal("smart writer bypassed")
	}
}

func TestLegacyGatewayModeSwitch(t *testing.T) {
	for _, s := range []string{`{"Version":1,"Revision":1,"Active":{"enabled":true}}`, `{"Version":1,"Revision":1,"Active":{"enabled":false},"Trial":{}}`, `{"Version":1,"Revision":1,"Active":{"enabled":false},"Projection":{}}`, `{"Version":1,"Revision":1}`} {
		if gatewayDisabled([]byte(s)) {
			t.Fatal(s)
		}
	}
	if !gatewayDisabled([]byte(`{"Version":1,"Revision":1,"Active":{"enabled":false}}`)) {
		t.Fatal("confirmed disabled")
	}
}
