package localapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUpgradeAPIStatusCheckConfig(t *testing.T) {
	srv := NewServer(Config{})
	cur := UpgradeStatusResponse{
		Enabled:            true,
		Channel:            "stable",
		Mode:               "silent",
		CheckIntervalHours: 6,
		RequireSignature:   true,
		CurrentVersion:     "v0.5.0",
		LastResult:         "up_to_date",
	}
	srv.UpgradeStatus = func() UpgradeStatusResponse { return cur }
	srv.UpgradeCheck = func() (UpgradeStatusResponse, error) {
		cur.AvailableVersion = "v0.5.1"
		cur.LastResult = "update_available"
		return cur, nil
	}
	srv.UpgradeConfigure = func(patch UpgradeConfigPatch) (UpgradeStatusResponse, error) {
		if patch.Channel != nil && *patch.Channel == "bad" {
			return UpgradeStatusResponse{}, errors.New("invalid channel")
		}
		if patch.Channel != nil {
			cur.Channel = *patch.Channel
		}
		if patch.Mode != nil {
			cur.Mode = *patch.Mode
		}
		return cur, nil
	}

	// 1. GET /api/v1/upgrade/status
	req := httptest.NewRequest(http.MethodGet, "/api/v1/upgrade/status", nil)
	rec := httptest.NewRecorder()
	srv.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status GET: got %d want 200", rec.Code)
	}
	var statusResp struct {
		Success bool                  `json:"success"`
		Data    UpgradeStatusResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &statusResp); err != nil {
		t.Fatal(err)
	}
	if !statusResp.Success || statusResp.Data.Channel != "stable" || statusResp.Data.CurrentVersion != "v0.5.0" {
		t.Fatalf("unexpected status resp: %+v", statusResp)
	}

	// 2. POST /api/v1/upgrade/check
	req = httptest.NewRequest(http.MethodPost, "/api/v1/upgrade/check", nil)
	rec = httptest.NewRecorder()
	srv.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("check POST: got %d want 200 (%s)", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &statusResp); err != nil {
		t.Fatal(err)
	}
	if statusResp.Data.AvailableVersion != "v0.5.1" || statusResp.Data.LastResult != "update_available" {
		t.Fatalf("unexpected check resp: %+v", statusResp)
	}

	// 3. POST /api/v1/upgrade/config (valid)
	body := bytes.NewBufferString(`{"channel":"beta","mode":"notify"}`)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/upgrade/config", body)
	rec = httptest.NewRecorder()
	srv.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("config POST: got %d want 200 (%s)", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &statusResp); err != nil {
		t.Fatal(err)
	}
	if statusResp.Data.Channel != "beta" || statusResp.Data.Mode != "notify" {
		t.Fatalf("unexpected config resp: %+v", statusResp)
	}

	// 4. POST /api/v1/upgrade/config (invalid channel -> 400)
	body = bytes.NewBufferString(`{"channel":"bad"}`)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/upgrade/config", body)
	rec = httptest.NewRecorder()
	srv.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid config POST: got %d want 400", rec.Code)
	}
}

func TestUpgradeAPINotConfiguredReturns501(t *testing.T) {
	srv := NewServer(Config{})
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/upgrade/status"},
		{http.MethodPost, "/api/v1/upgrade/check"},
		{http.MethodPost, "/api/v1/upgrade/config"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString(`{}`))
		rec := httptest.NewRecorder()
		srv.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotImplemented {
			t.Fatalf("%s %s: got %d want 501", tc.method, tc.path, rec.Code)
		}
	}
}

func TestUpgradeAPIStatusV2MergesPolicyFields(t *testing.T) {
	srv := NewServer(Config{})
	srv.UpgradeStatus = func() UpgradeStatusResponse {
		return UpgradeStatusResponse{
			Enabled:        true,
			Channel:        "beta",
			Mode:           "silent",
			CurrentVersion: "0.5.0-rc.16",
		}
	}
	srv.UpgradeStatusV2 = func(context.Context) (any, bool, error) {
		return json.RawMessage(`{"transaction_id":"tx-123","plan_id":"native-bundle","phase":"COMMITTED","generation":"tx-123"}`), true, nil
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/upgrade/status", nil)
	rec := httptest.NewRecorder()
	srv.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status GET: got %d want 200 (%s)", rec.Code, rec.Body.String())
	}
	var resp struct {
		Success bool           `json:"success"`
		Data    map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Success {
		t.Fatalf("expected success=true, got %+v", resp)
	}
	if resp.Data["channel"] != "beta" || resp.Data["enabled"] != true || resp.Data["current_version"] != "0.5.0-rc.16" {
		t.Fatalf("missing merged policy fields: %+v", resp.Data)
	}
	if resp.Data["transaction_id"] != "tx-123" || resp.Data["phase"] != "COMMITTED" || resp.Data["generation"] != "tx-123" {
		t.Fatalf("missing v2 transaction fields: %+v", resp.Data)
	}
}
