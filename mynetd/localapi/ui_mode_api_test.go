package localapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUIModeAPIDefaultAndRoundTrip(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	t.Setenv("MYNET_DATA_HOME", "")
	t.Setenv("MYNET_CONFIG_HOME", "")

	srv := &Server{}

	// 1. 默认应为 lite
	req := httptest.NewRequest(http.MethodGet, "/api/v1/ui/mode", nil)
	rec := httptest.NewRecorder()
	srv.handleUIMode(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status=%d body=%s", rec.Code, rec.Body.String())
	}
	var env struct {
		Success bool        `json:"success"`
		Data    UIModeState `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || !env.Success || env.Data.Mode != UIModeLite {
		t.Fatalf("expected default lite, got %+v err=%v", env, err)
	}

	// 2. PUT pro 应归一化为 expert 并持久化
	body := bytes.NewBufferString(`{"mode":"pro","source":"gui"}`)
	req = httptest.NewRequest(http.MethodPut, "/api/v1/ui/mode", body)
	rec = httptest.NewRecorder()
	srv.handleUIMode(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT status=%d body=%s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || !env.Success || env.Data.Mode != UIModeExpert || env.Data.Source != "gui" {
		t.Fatalf("expected expert from gui, got %+v err=%v", env, err)
	}

	// 3. 再次 GET 读回 expert
	req = httptest.NewRequest(http.MethodGet, "/api/v1/ui/mode", nil)
	rec = httptest.NewRecorder()
	srv.handleUIMode(rec, req)
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Data.Mode != UIModeExpert {
		t.Fatalf("expected persisted expert, got %+v", env)
	}

	// 4. 非法模式拒绝 400
	req = httptest.NewRequest(http.MethodPut, "/api/v1/ui/mode", bytes.NewBufferString(`{"mode":"invalid"}`))
	rec = httptest.NewRecorder()
	srv.handleUIMode(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid mode, got %d", rec.Code)
	}
}
