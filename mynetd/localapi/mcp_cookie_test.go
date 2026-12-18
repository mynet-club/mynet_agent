package localapi

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAS04WebCookieCannotAuthorize(t *testing.T) {
	s := NewServer(Config{})
	h := s.withSecurity(s.mux)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "http://localhost/missing", nil))
	cookies := w.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected ordinary local cookie")
	}
	for _, path := range []string{"confirm", "execute", "cancel", "status"} {
		method := "POST"
		if path == "status" {
			method = "GET"
		}
		r := httptest.NewRequest(method, "http://localhost/api/v1/assistant/operations/"+path, strings.NewReader("{}"))
		r.AddCookie(cookies[0])
		r.Header.Set("Authorization", "Bearer "+cookies[0].Value)
		r.Header.Set("Origin", "http://localhost")
		r.Header.Set("X-Mynet-User-Event", "click")
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 401 && w.Code != 403 {
			t.Errorf("ordinary browser cookie reached %s handler: %d", path, w.Code)
		}
	}
}
