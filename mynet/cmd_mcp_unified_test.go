package mynet

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUnifiedStdioErrorCorrelation(t *testing.T) {
	for _, body := range []string{"", "bad", strings.Repeat("a", 4*1024*1024+1)} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) }))
		var out, diag bytes.Buffer
		code := runMCPStdioBridge(server.URL, strings.NewReader("{\"method\":\"tools/list\",\"id\":\"req\"}\n{\"method\":\"notifications/initialized\"}\n"), &out, &diag)
		server.Close()
		var result struct {
			ID    string
			Error any
		}
		if code != 0 || json.Unmarshal(out.Bytes(), &result) != nil || result.ID != "req" || result.Error == nil {
			t.Fatal("lost request correlation", code, out.Len())
		}
	}
}
