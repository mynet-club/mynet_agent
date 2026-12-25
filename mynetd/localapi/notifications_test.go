package localapi

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNotificationSessionIsolation(t *testing.T) {
	s := &Server{}
	valid := true
	raw := []byte(`{"node_id":"7","tenant_id":"2","user_id":"3","unread_count":1}`)
	w := map[string]any{"logged_in": true, "user_id": "3", "tenant_id": "2"}
	n := map[string]any{"node_id": "7"}
	read := func() bool { return s.notifications.snapshot(w, n) != nil }
	s.UpdateNotifications("8", raw, func() bool { return true })
	if read() {
		t.Fatal("wrong signed node")
	}
	for i := 0; i < 2; i++ {
		s.UpdateNotifications("7", raw, func() bool { return valid })
	}
	if !read() || s.runtimeReads.revision != 1 {
		t.Fatal("cache missing or duplicate wakeup")
	}
	for key, bad := range map[string]any{"logged_in": false, "user_id": "4", "tenant_id": "5"} {
		old := w[key]
		w[key] = bad
		if read() {
			t.Fatal(key)
		}
		w[key] = old
	}
	valid = false
	if read() {
		t.Fatal("invalid session")
	}
	valid = true
	s.notifications.received = time.Now().Add(-2 * time.Minute)
	if read() {
		t.Fatal("stale summary")
	}
}

func TestExperienceStateReturnsCurrentNotificationsOnly(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	if err := os.MkdirAll(filepath.Join(home, "conf"), 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(home, "conf", "credential.json")
	if err := os.WriteFile(file, []byte(`{"user_id":"3","tenant_id":"2"}`), 0600); err != nil {
		t.Fatal(err)
	}
	s := NewServer(Config{})
	s.Ops = func([]string) (any, error) { return map[string]any{"stdout": `{"node_id":"7","state":"RUNNING"}`}, nil }
	s.UpdateNotifications("7", []byte(`{"node_id":"7","user_id":"3","tenant_id":"2","pending_xfer_count":1}`), func() bool { return true })
	check := func(want bool) {
		t.Helper()
		w := httptest.NewRecorder()
		s.mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/experience/state", nil))
		if w.Code != 200 || strings.Contains(w.Body.String(), `"pending_xfer_count":1`) != want {
			t.Fatalf("status=%d want visible=%v", w.Code, want)
		}
	}
	check(true)
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	check(false)
}
