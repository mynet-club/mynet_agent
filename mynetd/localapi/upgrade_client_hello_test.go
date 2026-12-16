package localapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUpgradeClientHelloEndpoint(t *testing.T) {
	srv := NewServer(Config{})
	var gotReq UpgradeClientHelloRequest
	srv.UpgradeClientHello = func(req UpgradeClientHelloRequest) (UpgradeStatusResponse, error) {
		gotReq = req
		return UpgradeStatusResponse{
			Channel:                 "beta",
			InstallMode:             req.ClientType,
			InstalledProductVersion: "v0.5.0-rc.13",
			ManifestLoaded:          true,
			ManifestAligned:         true,
			MCPToolsDigest:          MCPToolsDigest(),
			ClientHello:             &req,
		}, nil
	}

	body, _ := json.Marshal(UpgradeClientHelloRequest{
		ClientType:       "desktop",
		DesktopVersion:   "0.5.0-rc.13",
		DesktopExePath:   "/Applications/MyNet Desktop.app/Contents/MacOS/mynet-desktop",
		DesktopExeSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		TrayBundled:      true,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/upgrade/client-hello", bytes.NewReader(body))
	req.Host = "127.0.0.1"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if gotReq.ClientType != "desktop" || gotReq.DesktopVersion != "0.5.0-rc.13" || !gotReq.TrayBundled {
		t.Fatalf("unexpected client-hello payload: %+v", gotReq)
	}
	var resp struct {
		Success bool                  `json:"success"`
		Data    UpgradeStatusResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Success || !resp.Data.ManifestAligned || resp.Data.InstallMode != "desktop" {
		t.Fatalf("unexpected response: %+v", resp)
	}
}
