package upgrade

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestAgentRequiresPair(t *testing.T) {
	for _, name := range agentBinaryNames {
		art, srv := serveArtifact(t, makeTgz(t, "top", map[string]string{name: "unexpected"}))
		dir := seedBinDir(t, map[string]string{"mynet": "old", "mynetd": "old"})
		if err := InstallWith(art, InstallOptions{BinDir: dir, HTTPDoer: srv.Client(), HealthCheck: func(string) error { return nil }}); err == nil {
			t.Fatal("accepted incomplete pair", name)
		}
		for _, file := range agentBinaryNames {
			if readFile(t, filepath.Join(dir, file)) != "old" {
				t.Fatal(file)
			}
		}
	}
}

func TestAgentSwitch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fixtures")
	}
	for _, failure := range []string{"", "stop", "start", "health", "version", "missing"} {
		t.Run("failure-"+failure, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("MYNET_HOME", home)
			state := filepath.Join(home, "state")
			if err := os.MkdirAll(state, 0700); err != nil {
				t.Fatal(err)
			}
			keyDir := filepath.Join(home, "conf", "local", "17", "security")
			if err := os.MkdirAll(keyDir, 0700); err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(keyDir, "17.private")
			if err := os.WriteFile(marker, make([]byte, 128), 0000); err != nil {
				t.Fatal(err)
			}
			defer os.Remove(marker)
			before, err := os.Stat(marker)
			if err != nil {
				t.Fatal(err)
			}
			bin := seedBinDir(t, map[string]string{"mynet": "old-cli", "mynetd": "old-daemon"})
			stage := seedBinDir(t, map[string]string{"mynet": "#!/bin/sh\necho v2.0.0\n", "mynetd": "#!/bin/sh\necho mynetd v2.0.0\n"})
			if failure == "version" {
				os.WriteFile(filepath.Join(stage, "mynetd"), []byte("#!/bin/sh\necho mynetd v1\n"), 0755)
			}
			if failure == "missing" {
				os.Remove(filepath.Join(stage, "mynetd"))
			}
			p, err := BeginPending(state, PendingUpgrade{Managed: true, Stage: stage, Component: ComponentMynet, ToVersion: "2.0.0", BinDir: bin, Files: agentBinaryNames})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = BeginPending(state, PendingUpgrade{Component: ComponentUTC}); err == nil {
				t.Fatal("overwrote pending")
			}
			if done, err := CommitPending(state); done != nil || err != nil {
				t.Fatal("daemon committed helper transaction")
			}
			if rb, _, err := RecordBootAttempt(state, time.Now().Add(time.Hour)); err != nil || rb {
				t.Fatal("daemon took ownership")
			}
			starts := 0
			err = applyPair(state, &p, agentOps{service: func(start bool) error {
				if start {
					starts++
					if starts == 1 && failure == "start" {
						return errors.New("start")
					}
				} else if failure == "stop" {
					return errors.New("stop")
				}
				return nil
			}, health: func(string) error {
				if failure == "health" {
					return errors.New("health")
				}
				return nil
			}})
			after, statErr := os.Stat(marker)
			if statErr != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
				t.Fatal("identity marker changed")
			}
			if (err != nil) != (failure != "") {
				t.Fatalf("unexpected result %v", err)
			}
			if pending, e := LoadPending(state); e != nil || pending != nil {
				t.Fatal("pending not resolved")
			}
			if failure == "" {
				if starts != 1 || checkPair(bin, p.ToVersion) != nil {
					t.Fatal("bad commit")
				}
				return
			}
			if readFile(t, filepath.Join(bin, "mynet")) != "old-cli" || readFile(t, filepath.Join(bin, "mynetd")) != "old-daemon" {
				t.Fatal("incomplete rollback")
			}
			if failure != "stop" && (!IsBlocked(state, ComponentMynet, p.ToVersion) || starts < 1) {
				t.Fatal("missing restart or blocklist")
			}
		})
	}
}

func TestAgentHealthIndependentOfMCP(t *testing.T) {
	for _, tc := range []struct {
		version     string
		success, ok bool
	}{{"v2", true, true}, {"v1", true, false}, {"v2", false, false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/api/v1/upgrade/status" {
				t.Errorf("unexpected dependency: %s %s", r.Method, r.URL.Path)
				http.NotFound(w, r)
				return
			}
			fmt.Fprintf(w, `{"success":%t,"data":{"current_version":%q}}`, tc.success, tc.version)
		}))
		err := probeAgent(context.Background(), srv.URL, "2")
		srv.Close()
		if (err == nil) != tc.ok {
			t.Fatalf("%+v: %v", tc, err)
		}
	}
}

func TestUpdateLockAndIncompleteSnapshot(t *testing.T) {
	state := t.TempDir()
	unlock, err := LockUpdates(state)
	if err != nil {
		t.Fatal(err)
	}
	if release, err := LockUpdates(state); err == nil {
		release()
		t.Fatal("concurrent lock")
	}
	unlock()
	dir := seedBinDir(t, map[string]string{"mynet": "old", "mynetd": "old"})
	p, err := BeginPending(state, PendingUpgrade{Component: ComponentMynet, Files: agentBinaryNames, BinDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "mynet"), []byte("new"), 0755); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(filepath.Join(p.BackupDir, "mynetd")); err != nil {
		t.Fatal(err)
	}
	if err = RollbackPending(state, "test"); err == nil {
		t.Fatal("lost backup ignored")
	}
	if readFile(t, filepath.Join(dir, "mynet")) != "new" {
		t.Fatal("partial rollback")
	}
	if _, err = os.Stat(filepath.Join(dir, "mynetd")); err != nil {
		t.Fatal(err)
	}
	if p, err := LoadPending(state); err != nil || p == nil {
		t.Fatal("recovery record lost")
	}
}

func TestAgentEditionSelection(t *testing.T) {
	all := []Artifact{
		{Product: "mynet_agent", Component: ComponentMynet, Version: "v3", Platform: "linux/amd64"},
		{Product: "mynet_lite", Component: ComponentMynet, Version: "v2", Platform: "linux/amd64"},
	}
	req := CandidateRequest{Component: ComponentMynet, Product: "mynet_lite", Platform: "linux/amd64", Channel: "stable", CurrentVersion: "v1"}
	selected, reason := SelectCandidate(all, req)
	if selected == nil || selected.Product != "mynet_lite" {
		t.Fatalf("edition mismatch: %+v %s", selected, reason)
	}
	if selected, _ = SelectCandidate(all[:1], req); selected != nil {
		t.Fatal("fell back to slim")
	}
}
