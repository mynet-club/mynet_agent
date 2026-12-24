package main

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/utc/endpoint"
	"github.com/mynet-club/mynet_agent/mynetd/localapi"
)

func TestUTCPairIntentConcurrentWritersPreservePeers(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	mgr := newUTCManager(context.Background())

	const writers = 32
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(peer uint64) {
			defer wg.Done()
			<-start
			_, err := mgr.SetPairIntent(peer, true)
			errs <- err
		}(uint64(1000 + i))
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := endpoint.LoadPairIntents(home)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(loaded.List()); got != writers {
		t.Fatalf("concurrent intent updates lost peers: got %d, want %d", got, writers)
	}
}

func TestUTCSyncAfterStopDoesNotResurrectDisabledManager(t *testing.T) {
	home, err := os.MkdirTemp("/tmp", "u")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	conf := filepath.Join(home, "utcd.conf")
	refs := filepath.Join(home, "utcd.refs")
	t.Setenv("MYNET_HOME", home)
	t.Setenv("MYNET_UTC_CONFIG", conf)
	t.Setenv("MYNET_UTC_REFS", refs)
	for name, value := range map[string]string{
		"identity.ref": "identity=fixture\n",
		"trust.ref":    "trust=fixture\n",
		"material.ref": "material=fixture\n",
	} {
		if err := os.WriteFile(filepath.Join(home, name), []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ensureUTCRefs(refs); err != nil {
		t.Fatal(err)
	}
	mgr := newUTCManager(context.Background())
	mgr.Stop()
	_, err = mgr.Sync(localapi.UTCSyncRequest{
		EdgeCandidates: []string{"127.0.0.1:19447"},
		Peers:          []localapi.UTCSyncPeer{{Name: "peer", TransportID: 2002}},
	})
	if err != nil {
		t.Fatal(err)
	}
	status := mgr.Status()
	if status.Enabled || status.Running {
		t.Fatalf("sync revived a stopped/disabled manager: enabled=%t running=%t", status.Enabled, status.Running)
	}
}

func TestUTCSetEnabledWaitsForConfigurationTransaction(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	mgr := newUTCManager(context.Background())
	mgr.bundleMu.Lock()
	done := make(chan error, 1)
	started := make(chan struct{})
	go func() {
		close(started)
		_, err := mgr.SetEnabled(false)
		done <- err
	}()
	<-started
	select {
	case err := <-done:
		mgr.bundleMu.Unlock()
		t.Fatalf("SetEnabled escaped the config transaction lock (err=%v)", err)
	case <-time.After(10 * time.Millisecond):
	}
	mgr.bundleMu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
