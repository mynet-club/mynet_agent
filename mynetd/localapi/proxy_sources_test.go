package localapi

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

func TestProxySourcesMutation(t *testing.T) {
	dir := t.TempDir()
	s := NewServer(Config{ProxyConfDir: dir})
	wireProxyStore(s)
	st := &domain.ProxyIntentState{Local: &domain.StampedProxyPolicy{Policy: samplePolicy()}}
	if err := s.ProxySave(dir, st); err != nil {
		t.Fatal(err)
	}
	gateway, fail, calls := false, false, 0
	s.Ops = func(argv []string) (any, error) {
		switch strings.Join(argv, " ") {
		case "config form --json":
			if gateway {
				return map[string]any{"stdout": `{"mode":"gw","source_acl":true}`}, nil
			}
			return map[string]any{"stdout": `{"mode":"pc"}`}, nil
		case "proxy apply --sources":
			calls++
			if fail {
				return nil, errors.New("invalid transaction")
			}
		default:
			t.Fatalf("unexpected command %v", argv)
		}
		return nil, nil
	}
	post := func(body string, status int) {
		t.Helper()
		w := httptest.NewRecorder()
		s.mux.ServeHTTP(w, httptest.NewRequest("POST", "/api/v1/plugin/proxy/sources", strings.NewReader(body)))
		if w.Code != status {
			t.Fatalf("%d: %s", w.Code, w.Body.String())
		}
	}
	valid := `{"enabled":true,"lan":["br-lan"],"rules":[{"all":true,"action":"proxy"}]}`
	post(`{"enabled":true,"rules":[]}`, 400)
	post(`{"unknown":true}`, 400)
	post(valid, 409)
	if st.SourceACL != nil || calls != 0 {
		t.Fatal("changed PC")
	}
	gateway = true
	post(valid, 200)
	fail = true
	post(`{"enabled":false}`, 409)
	if calls != 2 || st.SourceACL == nil || !st.SourceACL.Enabled {
		t.Fatal("rollback failed")
	}
	st.Local.Policy.Enabled = false
	post(`{"enabled":false}`, 200)
	if calls != 2 || st.SourceACL.Enabled {
		t.Fatal("inactive client")
	}
}
