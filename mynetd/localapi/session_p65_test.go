package localapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

func TestP65ShareCapturesSessionBeforeOps(t *testing.T) {
	for _, tc := range []struct{ route, body string }{
		{"config", `{"enabled":false}`},
		{"serve", `{"action":"stop"}`},
	} {
		t.Run(tc.route, func(t *testing.T) {
			dir := t.TempDir()
			s := NewServer(Config{Listen: "127.0.0.1:0", ProxyConfDir: dir})
			session := "A"
			reported := make(chan string, 1)
			s.CaptureShareStatus = func() func(bool, bool, string) error {
				owner := session
				return func(running, allow bool, name string) error {
					reported <- owner
					return nil
				}
			}
			s.Ops = func(argv []string) (any, error) {
				if len(argv) < 2 || argv[0] != "share" || argv[1] != tc.route {
					t.Fatalf("unexpected operation %v", argv)
				}
				session = "B"
				return map[string]any{"path": dir, "running": false}, nil
			}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/share/"+tc.route, strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			s.mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK || session != "B" {
				t.Fatalf("share POST status=%d session=%s", rec.Code, session)
			}
			select {
			case owner := <-reported:
				if owner != "A" {
					t.Fatalf("A's share result routed to %s", owner)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("captured share callback never ran")
			}
		})
	}
}

func TestP65ProxySessionChangeDuringOpsPreventsLateSave(t *testing.T) {
	s := NewServer(Config{Listen: "127.0.0.1:0", ProxyConfDir: t.TempDir()})
	wireProxyStore(s)
	session := "A"
	var captured, saved, reported []string
	save := s.ProxySave
	s.ProxySave = func(dir string, st *domain.ProxyIntentState) error {
		saved = append(saved, session)
		return save(dir, st)
	}
	s.CaptureProxyWriteback = func() (ProxyWritebackFunc, func() bool) {
		owner := session
		captured = append(captured, owner)
		return func(domain.ProxyPolicy, int64) (int64, error) {
			reported = append(reported, owner)
			return 99, nil
		}, func() bool { return session == owner }
	}
	s.ProxyWriteback = func(domain.ProxyPolicy, int64) (int64, error) {
		t.Fatal("used unpinned proxy callback")
		return 0, nil
	}
	s.Ops = func(argv []string) (any, error) {
		if session == "A" {
			if strings.Join(argv, " ") != "plugin apply proxy" {
				t.Fatalf("unexpected first operation %v", argv)
			}
			session = "B"
		}
		return nil, nil
	}
	body, err := json.Marshal(map[string]any{"policy": samplePolicy()})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/plugin/proxy", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)
	if session != "B" || len(captured) != 1 || captured[0] != "A" {
		t.Fatalf("expected A capture before A→B switch, got session=%s captured=%v status=%d", session, captured, rec.Code)
	}
	if len(reported) != 0 || len(saved) != 1 || saved[0] != "A" {
		t.Fatalf("stale proxy mutation: writebacks=%v saves=%v", reported, saved)
	}
}
