package localapi

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/utils"
)

func TestLANDiscoverySwitch(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	t.Setenv("MYNET_RUN_ROOT", filepath.Join(home, "run"))
	conf := filepath.Join(home, "conf")
	if err := os.MkdirAll(conf, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(conf, "mode.json"), []byte(`{"mode":"local","active":{"node_id":"100"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	dir, err := utils.NodeRuntimePath("local", "100")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s := NewServer(Config{})
	call := func(method, body string, code int) {
		t.Helper()
		w := httptest.NewRecorder()
		s.handleLANDiscovery(w, httptest.NewRequest(method, "/api/v1/lan-discovery", strings.NewReader(body)))
		if w.Code != code {
			t.Fatalf("status %d, want %d: %s", w.Code, code, w.Body.String())
		}
	}
	path := filepath.Join(dir, "lan.disabled")
	call(http.MethodGet, "", 405)
	call(http.MethodPut, `{"node_id":"101","enabled":false}`, 409)
	call(http.MethodPut, `{"node_id":"100"}`, 400)
	call(http.MethodPut, `{"node_id":"100","enabled":false}`, 200)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("runtime disable marker missing: %v", err)
	}
	call(http.MethodPut, `{"node_id":"100","enabled":false}`, 200)
	call(http.MethodPut, `{"node_id":"100","enabled":true}`, 200)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("disable marker remains: %v", err)
	}
	call(http.MethodPut, `{"node_id":"100","enabled":true}`, 200)
}
