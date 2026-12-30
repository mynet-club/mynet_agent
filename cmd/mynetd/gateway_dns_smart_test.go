package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/utils"
)

func TestSmartDNSDesiredIndependentOfLegacy(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	t.Setenv("MYNET_CONFIG_HOME", t.TempDir())
	t.Setenv("MYNET_DATA_HOME", t.TempDir())
	m := newGatewayDNSManager(context.Background())
	m.isGateway = func() bool { return true }
	path := filepath.Join(utils.LocalConfDir(), "smart_dns.json")
	if err := os.WriteFile(path, []byte(`{"generation":1234567890123456789,"listen":"0.0.0.0:15353"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got := m.smartDesired(); !got.want || got.version != 1234567890123456789 || got.listenAddr != "0.0.0.0:15353" {
		t.Fatal(got)
	}
	if got := m.defaultLoadDesired(); got.want {
		t.Fatal("smart slot changed legacy intent")
	}
	m.isGateway = func() bool { return false }
	if got := m.smartDesired(); got.want {
		t.Fatal("started in PC mode")
	}
	m.isGateway = func() bool { return true }
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got := m.smartDesired(); got.want {
		t.Fatal("started without an installed plan")
	}
}

type fakeSmartDNSProc struct {
	listen   string
	version  uint64
	reloaded int
	stopped  int
	done     chan struct{}
}

func (f *fakeSmartDNSProc) Reload() error         { f.reloaded++; return nil }
func (f *fakeSmartDNSProc) Done() <-chan struct{} { return f.done }
func (f *fakeSmartDNSProc) Stop() error {
	f.stopped++
	select {
	case <-f.done:
	default:
		close(f.done)
	}
	return nil
}

func TestSmartDNSReconcileVersionedLifecycle(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	t.Setenv("MYNET_CONFIG_HOME", t.TempDir())
	t.Setenv("MYNET_DATA_HOME", t.TempDir())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var procs []*fakeSmartDNSProc
	m := newGatewayDNSManager(ctx)
	m.isGateway = func() bool { return true }
	m.loadDesired = m.smartDesired
	m.startVersionedProc = func(listenAddr string, version uint64) (gatewayDNSProcess, error) {
		p := &fakeSmartDNSProc{listen: listenAddr, version: version, done: make(chan struct{})}
		procs = append(procs, p)
		return p, nil
	}

	path := filepath.Join(utils.LocalConfDir(), "smart_dns.json")
	if err := os.WriteFile(path, []byte(`{"generation":101,"listen":"0.0.0.0:15353"}`), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. Initial reconcile starts gen 101.
	m.Reconcile()
	if len(procs) != 1 || procs[0].version != 101 || procs[0].listen != "0.0.0.0:15353" {
		t.Fatalf("unexpected initial procs: %+v", procs)
	}

	// 2. Same generation sends Reload rather than restarting.
	m.Reconcile()
	if len(procs) != 1 || procs[0].reloaded != 1 || procs[0].stopped != 0 {
		t.Fatalf("expected reload on same generation: %+v", procs[0])
	}

	// 3. Keep both sockets while the worker loads a new generation.
	if err := os.WriteFile(path, []byte(`{"generation":202,"listen":"0.0.0.0:15353"}`), 0600); err != nil {
		t.Fatal(err)
	}
	m.Reconcile()
	if len(procs) != 1 || procs[0].stopped != 0 || procs[0].reloaded != 2 || m.version != 202 {
		t.Fatalf("expected hot reload on new generation: %+v", procs)
	}

	// 4. Removing smart_dns.json stops gen 202 gracefully.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	m.Reconcile()
	if procs[0].stopped != 1 {
		t.Fatalf("expected stop on plan removal: %+v", procs[0])
	}

	// 5. Parent TriggerReconcile forwards to smart child.
	parent := newGatewayDNSManager(ctx)
	child := newGatewayDNSManager(ctx)
	parent.smart = child
	parent.TriggerReconcile()
	select {
	case <-child.triggerCh:
	default:
		t.Fatal("parent TriggerReconcile did not notify smart child")
	}
}
