package upgrade

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestSystemRuntimeAgentVersionGNBRouteAndUTCPreservation(t *testing.T) {
	var mu sync.Mutex
	active := map[string]bool{
		"mynetd":    true,
		"mynet_gnb": true,
		"utcd":      true,
		"utc-edge":  false, // User has NOT enabled bandwidth sharing.
	}
	var actions []string
	var routesReplayed bool
	var utcChecked []string

	runningVersion := "0.5.0-rc.14"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		v := runningVersion
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"daemon":"mynetd","version":"` + v + `"}}`))
	}))
	defer srv.Close()

	root := t.TempDir()
	rt := NewRuntimeV2WithOptions(RuntimeOptionsV2{
		Root:          root,
		ManagedRoot:   root,
		AllowNonLinux: true,
		StatusURL:     srv.URL,
		AgentTimeout:  2 * time.Second,
		DriverTimeout: 2 * time.Second,
		UTCTimeout:    2 * time.Second,
		PollInterval:  20 * time.Millisecond,
		Control: func(action, unit string) error {
			mu.Lock()
			defer mu.Unlock()
			actions = append(actions, action+":"+unit)
			switch action {
			case "is-active":
				if active[unit] {
					return nil
				}
				return ErrUnitInactiveV2
			case "stop":
				active[unit] = false
				return nil
			case "start":
				active[unit] = true
				if unit == "mynetd" {
					runningVersion = "0.5.0-rc.15"
				}
				return nil
			}
			return nil
		},
		PostStartGNB: func() error {
			routesReplayed = true
			return nil
		},
		TunReady: func() bool {
			return routesReplayed
		},
		CheckUTC: func(unit string) error {
			utcChecked = append(utcChecked, unit)
			return nil
		},
	})

	running, err := rt.Running([]string{"mynet-agent", "gnb", "utc-client"})
	if err != nil {
		t.Fatal(err)
	}
	// utc-edge was inactive and must NOT be included.
	if !slices.Equal(running, []string{"mynetd", "mynet_gnb", "utcd"}) {
		t.Fatalf("unexpected running services: %v", running)
	}
	if err := rt.Stop(running); err != nil {
		t.Fatal(err)
	}

	nextGen := GenerationV2{
		ID: "tx-next",
		Packages: map[string]ReleaseV2{
			"mynet-agent": {Version: "0.5.0-rc.15"},
			"gnb":         {Version: "1.6.9-rc.15"},
			"utc-client":  {Version: "0.2.0"},
		},
	}
	if err := rt.StartAndCheck(nextGen, running); err != nil {
		t.Fatalf("StartAndCheck failed: %v", err)
	}
	if !routesReplayed {
		t.Fatal("expected GNB local routes to be replayed after restart")
	}
	if !slices.Equal(utcChecked, []string{"utcd"}) {
		t.Fatalf("expected only utcd checked, got %v", utcChecked)
	}
	if active["utc-edge"] {
		t.Fatal("utc-edge must remain stopped after utc-client upgrade")
	}
}

func TestSystemRuntimeHealthChecksRejectWrongVersionAndBrokenTUN(t *testing.T) {
	t.Run("mynetd_version_mismatch_fails", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"daemon":"mynetd","version":"0.5.0-rc.14"}}`))
		}))
		defer srv.Close()

		root := t.TempDir()
		rt := NewRuntimeV2WithOptions(RuntimeOptionsV2{
			Root:          root,
			ManagedRoot:   root,
			AllowNonLinux: true,
			StatusURL:     srv.URL,
			AgentTimeout:  120 * time.Millisecond,
			PollInterval:  20 * time.Millisecond,
			Control:       func(action, unit string) error { return nil },
		})
		gen := GenerationV2{ID: "tx-new", Packages: map[string]ReleaseV2{"mynet-agent": {Version: "0.5.0-rc.15"}}}
		if err := rt.StartAndCheck(gen, []string{"mynetd"}); err == nil {
			t.Fatal("expected health check failure when mynetd still reports old version")
		}
	})

	t.Run("gnb_local_tun_failure_triggers_error", func(t *testing.T) {
		root := t.TempDir()
		rt := NewRuntimeV2WithOptions(RuntimeOptionsV2{
			Root:          root,
			ManagedRoot:   root,
			AllowNonLinux: true,
			DriverTimeout: 120 * time.Millisecond,
			PollInterval:  20 * time.Millisecond,
			Control:       func(action, unit string) error { return nil },
			PostStartGNB:  func() error { return nil },
			TunReady:      func() bool { return false },
		})
		gen := GenerationV2{ID: "tx-gnb", Packages: map[string]ReleaseV2{"gnb": {Version: "1.6.9-rc.15"}}}
		if err := rt.StartAndCheck(gen, []string{"mynet_gnb"}); err == nil {
			t.Fatal("expected health check failure when local TUN is not ready")
		}
	})

	t.Run("gnb_route_replay_failure_triggers_error", func(t *testing.T) {
		root := t.TempDir()
		rt := NewRuntimeV2WithOptions(RuntimeOptionsV2{
			Root:          root,
			ManagedRoot:   root,
			AllowNonLinux: true,
			DriverTimeout: 120 * time.Millisecond,
			PollInterval:  20 * time.Millisecond,
			Control:       func(action, unit string) error { return nil },
			PostStartGNB:  func() error { return errors.New("route apply failed") },
			TunReady:      func() bool { return true },
		})
		gen := GenerationV2{ID: "tx-gnb", Packages: map[string]ReleaseV2{"gnb": {Version: "1.6.9-rc.15"}}}
		if err := rt.StartAndCheck(gen, []string{"mynet_gnb"}); err == nil {
			t.Fatal("expected health check failure when route replay fails")
		}
	})
}
