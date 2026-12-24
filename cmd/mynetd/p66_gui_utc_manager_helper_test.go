package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/utc/provision"
	"github.com/mynet-club/mynet_agent/mynetd/localapi"
)

// TestP66GUIUTCManagerHelper is run only in the temporary test binary built
// by scripts/test_p66_utc_pair_budget_revoke.py. It exposes one real localapi
// listener and one real utcManager around a suite-generated v3 utcd config.
func TestP66GUIUTCManagerHelper(t *testing.T) {
	readyPath := os.Getenv("MYNET_P66_HELPER_READY")
	if readyPath == "" {
		t.Skip("helper process mode only")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	home := os.Getenv("MYNET_HOME")
	node := os.Getenv("MYNET_P66_NODE")
	config := os.Getenv("MYNET_UTC_CONFIG")
	if home == "" || node == "" || config == "" {
		t.Fatal("isolated helper environment is incomplete")
	}
	manager := newUTCManager(ctx)
	defer manager.Stop()
	manager.statePath = filepath.Join(home, "state", "utc", "enabled.json")
	if status := manager.Status(); !status.Configured || !status.RefsReady || status.Enabled || status.Running {
		t.Fatalf("unexpected isolated manager baseline configured=%t refs=%t enabled=%t running=%t",
			status.Configured, status.RefsReady, status.Enabled, status.Running)
	}
	server := localapi.NewServer(localapi.Config{})
	server.UTCStatus = manager.Status
	statusPath := os.Getenv("MYNET_P66_HELPER_STATUS")
	var observed []int
	writeStatus := func() {
		status := manager.Status()
		manager.mu.Lock()
		pid := manager.childPID
		manager.mu.Unlock()
		if pid != 0 && (len(observed) == 0 || observed[len(observed)-1] != pid) {
			observed = append(observed, pid)
		}
		payload, _ := json.Marshal(map[string]any{"enabled": status.Enabled, "running": status.Running,
			"pid": pid, "observed_pids": observed})
		if err := os.WriteFile(statusPath, payload, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	server.UTCSetEnabled = manager.SetEnabled
	server.UTCAction = func(actionCtx context.Context, action provision.Action) (provision.Outcome, error) {
		client, err := server.UTCActionClient(actionCtx, action.Node, "1", func() bool { return true })
		if err != nil {
			return provision.Outcome{}, err
		}
		if action.Node != node || action.Operation != "enable" {
			return provision.Outcome{}, provision.ErrAccount
		}
		return client.Execute(action, utcActionHost{m: manager, node: node, current: client.Current})
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := server.ServeListener(listener); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err := os.MkdirAll(filepath.Join(home, "conf"), 0o700); err != nil {
		t.Fatal(err)
	}
	localToken := make([]byte, 32)
	if _, err := rand.Read(localToken); err != nil {
		t.Fatal("cannot create isolated local test identity")
	}
	credential := map[string]string{"user_id": "p66-loopback-user-1", "tenant_id": "1",
		"token":                 hex.EncodeToString(localToken),
		"auth_token_expires_at": "2099-01-01T00:00:00Z", "refresh_token_expires_at": "2099-01-02T00:00:00Z"}
	encoded, _ := json.Marshal(credential)
	if err := os.WriteFile(filepath.Join(home, "conf", "credential.json"), encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	ready := map[string]string{"url": "http://" + listener.Addr().String(), "node_id": node}
	readyJSON, _ := json.Marshal(ready)
	if err := os.WriteFile(readyPath, readyJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.NewTimer(110 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-signals:
			t.Fatal("manager helper interrupted")
		case <-deadline.C:
			t.Fatal("GUI helper did not receive disable action")
		case <-ticker.C:
			status := manager.Status()
			manager.mu.Lock()
			childPID := manager.childPID
			manager.mu.Unlock()
			writeStatus()
			if !status.Enabled && !status.Running && childPID == 0 {
				if _, err := os.Stat(manager.statePath); err == nil {
					data, readErr := os.ReadFile(manager.statePath)
					if readErr == nil && string(data) == `{"enabled":false}` {
						writeStatus()
						manager.Stop()
						manager.mu.Lock()
						childPID = manager.childPID
						manager.mu.Unlock()
						if childPID != 0 {
							t.Fatal("manager retained a child PID after Stop")
						}
						return
					}
				}
			}
		}
	}
}
