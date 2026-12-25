package gateway

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestNotificationPushAndPongPerConnection(t *testing.T) {
	s := NewServer("", "")
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	ws := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/node/connect"
	conn := dialNode(t, ws, "inbox")
	defer conn.CloseNow()
	waitForConns(t, s, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	hint := map[string]string{"version": "rev1", "title": "private"}
	if err := s.Registry().Notify(ctx, "inbox", "notify", hint); err == nil {
		t.Fatal("unverified push")
	}
	s.Registry().MarkVerified("inbox")
	if err := s.Registry().Notify(ctx, "inbox", "notify", hint); err != nil {
		t.Fatal(err)
	}
	read := func(c *websocket.Conn, kind, version string) {
		t.Helper()
		_, raw, err := c.Read(ctx)
		var m struct {
			T      string
			Notify map[string]string
		}
		if err != nil || json.Unmarshal(raw, &m) != nil || m.T != kind || m.Notify["latest_cursor"] != version || strings.Contains(string(raw), "private") {
			t.Fatalf("frame: %s %v", raw, err)
		}
	}
	read(conn, "notify", "rev1")
	ping := func(c *websocket.Conn, version string) {
		if err := c.Write(ctx, websocket.MessageText, []byte(`{"t":"ping"}`)); err != nil {
			t.Fatal(err)
		}
		read(c, "pong", version)
	}
	ping(conn, "rev1")
	other := dialNode(t, ws, "other")
	defer other.CloseNow()
	ping(other, "")
	fresh := dialNode(t, ws, "inbox")
	defer fresh.CloseNow()
	ping(fresh, "")
}
