package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestMenuLayoutDiffersBetweenLiteAndExpert(t *testing.T) {
	lite := menuLayoutForUIMode("lite")
	expert := menuLayoutForUIMode("expert")

	if lite.Mode != uiModeLite || expert.Mode != uiModeExpert {
		t.Fatalf("unexpected normalized modes: lite=%q expert=%q", lite.Mode, expert.Mode)
	}
	if lite.ShowPeers || lite.ShowTraffic || lite.ShowRefreshRoutes || lite.ShowCloudNodes || lite.ShowDiag || lite.ShowAccelAdvanced {
		t.Fatalf("lite mode should hide expert menu entries: %+v", lite)
	}
	if !expert.ShowPeers || !expert.ShowTraffic || !expert.ShowRefreshRoutes || !expert.ShowCloudNodes || !expert.ShowDiag || !expert.ShowAccelAdvanced {
		t.Fatalf("expert mode should show full menu entries: %+v", expert)
	}
	if lite.PanelTitle == expert.PanelTitle || lite.ModeSwitchTitle == expert.ModeSwitchTitle {
		t.Fatalf("expected distinct titles between lite and expert")
	}
	if lite.ModeSwitchTitle != "专业模式" || expert.ModeSwitchTitle != "极简模式" {
		t.Fatalf("mode switches should name the destination: lite=%q expert=%q", lite.ModeSwitchTitle, expert.ModeSwitchTitle)
	}
	if normalizeTrayUIMode("pro") != uiModeExpert {
		t.Fatalf("pro alias should normalize to expert")
	}
}

func TestPanelURLForMode(t *testing.T) {
	if got := PanelURLForMode("127.0.0.1:8096", "lite"); got != "http://127.0.0.1:8096/gui/lite" {
		t.Fatalf("lite panel url=%q", got)
	}
	if got := PanelURLForMode("127.0.0.1:8096", "expert"); got != "http://127.0.0.1:8096/gui/local/home" {
		t.Fatalf("expert panel url=%q", got)
	}
}

type uiModeTestProber struct{}

func (uiModeTestProber) Probe() (Probe, error) { return Probe{Up: true, Valid: true}, nil }

func TestTraySyncAndToggleUIModeRoundTrip(t *testing.T) {
	var mu sync.Mutex
	serverMode := "expert"
	var lastSource string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != uiModePath {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    map[string]any{"mode": serverMode, "source": "gui"},
			})
		case http.MethodPut:
			var req struct {
				Mode   string `json:"mode"`
				Source string `json:"source"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			serverMode = req.Mode
			lastSource = req.Source
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    map[string]any{"mode": serverMode, "source": lastSource},
			})
		}
	}))
	defer srv.Close()

	base := strings.TrimPrefix(srv.URL, "http://")
	app := NewApp(uiModeTestProber{}, base)
	renders := 0
	app.renderFn = func() { renders++ }

	// 1. 从 localapi 同步 GUI 当前模式（expert）
	app.syncUIMode()
	if got := app.currentUIMode(); got != uiModeExpert {
		t.Fatalf("expected synced mode=expert, got %q", got)
	}
	if renders == 0 {
		t.Fatal("expected render triggered on mode change")
	}

	// 2. 托盘切换回 lite，并写回 localapi
	app.toggleUIMode()
	if got := app.currentUIMode(); got != uiModeLite {
		t.Fatalf("expected toggled mode=lite, got %q", got)
	}
	mu.Lock()
	if serverMode != "lite" || lastSource != "tray" {
		t.Fatalf("expected server mode=lite source=tray, got mode=%q source=%q", serverMode, lastSource)
	}
	mu.Unlock()
}
