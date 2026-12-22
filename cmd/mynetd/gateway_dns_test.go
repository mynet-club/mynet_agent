package main

import (
	"context"
	"sync"
	"testing"
	"time"
)

type fakeGatewayDNSProc struct {
	mu       sync.Mutex
	listen   string
	reloads  int
	stopped  int
	done     chan struct{}
	doneOnce sync.Once
}

func newFakeGatewayDNSProc(listen string) *fakeGatewayDNSProc {
	return &fakeGatewayDNSProc{
		listen: listen,
		done:   make(chan struct{}),
	}
}

func (f *fakeGatewayDNSProc) Reload() error {
	f.mu.Lock()
	f.reloads++
	f.mu.Unlock()
	return nil
}

func (f *fakeGatewayDNSProc) Stop() error {
	f.mu.Lock()
	f.stopped++
	f.mu.Unlock()
	f.doneOnce.Do(func() { close(f.done) })
	return nil
}

func (f *fakeGatewayDNSProc) Done() <-chan struct{} {
	return f.done
}

func (f *fakeGatewayDNSProc) crash() {
	f.doneOnce.Do(func() { close(f.done) })
}

func TestGatewayDNSManagerLifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		mu      sync.Mutex
		desired = gatewayDNSDesired{want: false, reason: "not_gateway"}
		started []*fakeGatewayDNSProc
	)

	mgr := newGatewayDNSManager(ctx)
	mgr.loadDesired = func() gatewayDNSDesired {
		mu.Lock()
		defer mu.Unlock()
		return desired
	}
	mgr.startProc = func(listenAddr string) (gatewayDNSProcess, error) {
		p := newFakeGatewayDNSProc(listenAddr)
		mu.Lock()
		started = append(started, p)
		mu.Unlock()
		return p, nil
	}

	// 1. PC 或 passthrough：绝不拉起子进程
	mgr.Reconcile()
	if len(started) != 0 {
		t.Fatalf("PC/passthrough should not start forwarder, got %d", len(started))
	}

	// 2. 网关 + 代理启用 + takeover：拉起 127.0.0.1:1953
	mu.Lock()
	desired = gatewayDNSDesired{want: true, listenAddr: "127.0.0.1:1953", reason: "takeover_active"}
	mu.Unlock()
	mgr.Reconcile()
	if len(started) != 1 || started[0].listen != "127.0.0.1:1953" {
		t.Fatalf("expected 1 started proc on 127.0.0.1:1953, got %d", len(started))
	}

	// 3. 监听地址未变再次 Reconcile：发 SIGHUP 热重载，不重启
	mgr.Reconcile()
	if len(started) != 1 {
		t.Fatalf("same listenAddr should reload, not restart (started=%d)", len(started))
	}
	if started[0].reloads != 1 {
		t.Fatalf("expected 1 reload, got %d", started[0].reloads)
	}

	// 4. 监听地址变更：停旧实例并按新地址启动
	mu.Lock()
	desired = gatewayDNSDesired{want: true, listenAddr: "127.0.0.1:1954", reason: "takeover_active"}
	mu.Unlock()
	mgr.Reconcile()
	if len(started) != 2 || started[1].listen != "127.0.0.1:1954" {
		t.Fatalf("listen change should restart on 127.0.0.1:1954, got %d", len(started))
	}
	if started[0].stopped != 1 {
		t.Fatalf("old proc should be stopped once, got %d", started[0].stopped)
	}

	// 5. 切回 passthrough 或关闭代理：停止子进程
	mu.Lock()
	desired = gatewayDNSDesired{want: false, reason: "mode_passthrough"}
	mu.Unlock()
	mgr.Reconcile()
	if started[1].stopped != 1 {
		t.Fatalf("passthrough should stop proc, got %d", started[1].stopped)
	}
}

func TestGatewayDNSManagerCrashRecoveryAndStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		mu      sync.Mutex
		started []*fakeGatewayDNSProc
	)

	mgr := newGatewayDNSManager(ctx)
	mgr.reconcilePeriod = time.Hour
	mgr.loadDesired = func() gatewayDNSDesired {
		return gatewayDNSDesired{want: true, listenAddr: "127.0.0.1:1953", reason: "takeover_active"}
	}
	mgr.startProc = func(listenAddr string) (gatewayDNSProcess, error) {
		p := newFakeGatewayDNSProc(listenAddr)
		mu.Lock()
		started = append(started, p)
		mu.Unlock()
		return p, nil
	}

	go mgr.Run(ctx)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(started)
		mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	if len(started) != 1 {
		mu.Unlock()
		t.Fatalf("expected initial start, got %d", len(started))
	}
	first := started[0]
	mu.Unlock()

	// 模拟子进程意外退出，验证退避后自动拉起
	first.crash()

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(started)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	mu.Lock()
	if len(started) < 2 {
		mu.Unlock()
		t.Fatalf("expected auto restart after crash, got %d", len(started))
	}
	second := started[1]
	mu.Unlock()

	mgr.Stop()
	if second.stopped != 1 {
		t.Fatalf("Stop() should terminate active child, got %d", second.stopped)
	}
}

func TestGatewayDNSManagerPlannedStopAndRestartNoBackoff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		mu      sync.Mutex
		desired = gatewayDNSDesired{want: true, listenAddr: "127.0.0.1:1953", reason: "takeover_active"}
		started []*fakeGatewayDNSProc
	)

	mgr := newGatewayDNSManager(ctx)
	mgr.loadDesired = func() gatewayDNSDesired {
		mu.Lock()
		defer mu.Unlock()
		return desired
	}
	mgr.startProc = func(listenAddr string) (gatewayDNSProcess, error) {
		p := newFakeGatewayDNSProc(listenAddr)
		mu.Lock()
		started = append(started, p)
		mu.Unlock()
		return p, nil
	}

	// 1. 首次拉起
	mgr.Reconcile()
	if len(started) != 1 {
		t.Fatalf("expected 1 started proc, got %d", len(started))
	}

	// 2. 主动变更监听地址触发重启：不应误触发退避重拉
	mu.Lock()
	desired = gatewayDNSDesired{want: true, listenAddr: "127.0.0.1:1954", reason: "takeover_active"}
	mu.Unlock()
	mgr.Reconcile()
	time.Sleep(50 * time.Millisecond)

	mgr.mu.Lock()
	restartBackoff := mgr.backoff
	mgr.mu.Unlock()
	if restartBackoff != 0 {
		t.Fatalf("planned restart must not schedule backoff retry, got backoff=%v", restartBackoff)
	}

	// 3. 主动切回 passthrough 停止：不应误触发退避重拉
	mu.Lock()
	desired = gatewayDNSDesired{want: false, reason: "mode_passthrough"}
	mu.Unlock()
	mgr.Reconcile()
	time.Sleep(50 * time.Millisecond)

	mgr.mu.Lock()
	stopBackoff := mgr.backoff
	curProc := mgr.proc
	mgr.mu.Unlock()
	if stopBackoff != 0 {
		t.Fatalf("planned passthrough stop must not schedule backoff retry, got backoff=%v", stopBackoff)
	}
	if curProc != nil {
		t.Fatalf("expected proc to be nil after passthrough stop")
	}
	select {
	case <-mgr.triggerCh:
		t.Fatalf("planned stop/restart must not trigger backoff reconcile")
	default:
	}
}
