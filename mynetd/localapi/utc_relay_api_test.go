package localapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUTCRelayLocalAPIRoutes(t *testing.T) {
	srv := NewServer(Config{Listen: "127.0.0.1:0", Token: "tok"})
	state := UTCRelayLocalStatus{
		Enabled:       false,
		Configured:    true,
		ListenPort:    19447,
		BandwidthMbps: 15,
		MaxPairs:      8,
		DetectedIPv6:  "240e:3b4:1111:2200::1",
	}
	srv.UTCRelayStatus = func() UTCRelayLocalStatus { return state }
	srv.UTCRelaySetEnabled = func(enabled bool) (UTCRelayLocalStatus, error) {
		state.Enabled = enabled
		state.Running = enabled
		return state, nil
	}
	srv.UTCRelayConfigure = func(req UTCRelayConfigRequest) (UTCRelayLocalStatus, error) {
		if req.BandwidthMbps > 0 {
			state.BandwidthMbps = req.BandwidthMbps
		}
		if req.EdgeID > 0 {
			state.EdgeID = req.EdgeID
		}
		return state, nil
	}

	// 1) GET status
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/utc/relay/status", nil)
	req.Host = "127.0.0.1:8096"
	srv.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want 200", rec.Code)
	}

	// 2) POST config
	body, _ := json.Marshal(UTCRelayConfigRequest{EdgeID: 10001, BandwidthMbps: 20})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/utc/relay/config", bytes.NewReader(body))
	req.Host = "127.0.0.1:8096"
	srv.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || state.BandwidthMbps != 20 || state.EdgeID != 10001 {
		t.Fatalf("POST config failed: code=%d state=%+v", rec.Code, state)
	}

	// 3) PUT toggle
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/api/v1/utc/relay/toggle", bytes.NewReader([]byte(`{"enabled":true}`)))
	req.Host = "127.0.0.1:8096"
	srv.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !state.Enabled || !state.Running {
		t.Fatalf("PUT toggle failed: code=%d state=%+v", rec.Code, state)
	}
}
