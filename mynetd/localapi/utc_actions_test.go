package localapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/mynet-club/mynet_agent/mynet/utc/provision"
)

func postUTCAction(t *testing.T, srv *Server, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/utc/actions", bytes.NewBufferString(body))
	srv.ensureToken(rec, req)
	req.AddCookie(rec.Result().Cookies()[0])
	rec = httptest.NewRecorder()
	srv.mux.ServeHTTP(rec, req)
	return rec
}

func TestUTCActionRejectsUnknownFieldsAndInvalidIDs(t *testing.T) {
	srv := NewServer(Config{})
	srv.UTCAction = func(context.Context, provision.Action) (provision.Outcome, error) {
		t.Fatal("invalid request reached action handler")
		return provision.Outcome{}, nil
	}
	for _, body := range []string{
		`{"node_id":"101","operation":"sync","extra":true}`,
		`{"node_id":"101","operation":"pair","peer_id":"101"}`,
		`{"node_id":"0","operation":"sync"}`,
		`{"node_id":"101","operation":"bogus"}`,
		`{"node_id":"101","operation":"pair"}`,
	} {
		rec := postUTCAction(t, srv, body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("body %s got %d, want 400", body, rec.Code)
		}
	}
}

func TestUTCActionUnavailableWhenNotInjected(t *testing.T) {
	rec := postUTCAction(t, NewServer(Config{}), `{"node_id":"101","operation":"sync"}`)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("got %d, want 503: %s", rec.Code, rec.Body.String())
	}
}

func TestUTCActionSuccessPassesTypedActionAndOutcome(t *testing.T) {
	srv := NewServer(Config{})
	want := provision.Action{Operation: "pair", Node: "101", Peer: "202"}
	var got provision.Action
	srv.UTCAction = func(_ context.Context, action provision.Action) (provision.Outcome, error) {
		got = action
		return provision.Outcome{Cloud: "paired", Applied: true, Message: "paired"}, nil
	}
	rec := postUTCAction(t, srv, `{"node_id":"101","operation":"pair","peer_id":"202"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("handler got action %+v, want %+v", got, want)
	}
	var response struct {
		Success bool              `json:"success"`
		Data    provision.Outcome `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil || !response.Success || response.Data.Cloud != "paired" || !response.Data.Applied {
		t.Fatalf("unexpected action response %s (decode err %v)", rec.Body.String(), err)
	}
}

func TestUTCActionReturnsConflictWhenConfigMutationBusy(t *testing.T) {
	srv := NewServer(Config{})
	srv.UTCAction = func(context.Context, provision.Action) (provision.Outcome, error) {
		t.Fatal("busy request reached action handler")
		return provision.Outcome{}, nil
	}
	if !srv.configMutation.TryLock() {
		t.Fatal("failed to acquire test mutation lock")
	}
	defer srv.configMutation.Unlock()
	rec := postUTCAction(t, srv, `{"node_id":"101","operation":"sync"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("got %d, want 409: %s", rec.Code, rec.Body.String())
	}
}

func TestUTCActionRequiresExistingSameOriginSession(t *testing.T) {
	srv := NewServer(Config{})
	handler := srv.withSecurity(srv.mux)
	calls := 0
	srv.UTCAction = func(context.Context, provision.Action) (provision.Outcome, error) {
		calls++
		return provision.Outcome{Applied: true}, nil
	}
	const base = "http://127.0.0.1:8096"
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest("GET", base+"/api/v1/utc/status", nil))
	cookies := get.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatal("missing browser session")
	}
	for _, tc := range []struct {
		cookie *http.Cookie
		origin string
		status int
	}{
		{nil, base, 401},
		{&http.Cookie{Name: AuthCookieName, Value: newToken()}, base, 401},
		{cookies[0], "http://127.0.0.1:8097", 403},
		{cookies[0], base, 200},
	} {
		req := httptest.NewRequest("POST", base+"/api/v1/utc/actions", bytes.NewBufferString(`{"node_id":"101","operation":"sync"}`))
		req.Header.Set("Origin", tc.origin)
		if tc.cookie != nil {
			req.AddCookie(tc.cookie)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.status || len(rec.Result().Cookies()) != 0 {
			t.Fatalf("status=%d want=%d or unexpectedly issued session", rec.Code, tc.status)
		}
	}
	if calls != 1 {
		t.Fatalf("dispatched %d actions", calls)
	}
}
