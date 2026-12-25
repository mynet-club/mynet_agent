package transport

import "testing"

func TestNotificationControlOnlyForwardsVersion(t *testing.T) {
	var received []string
	c := &Client{handlers: Handlers{OnEvent: func(kind string, data map[string]string) {
		if kind != "notify" || len(data) != 1 {
			t.Fatal("unexpected event", kind, data)
		}
		received = append(received, data["version"])
	}}}
	for _, frame := range []string{`{"t":"pong"}`, `{"t":"pong","notify":{"latest_cursor":"A","unread_count":99}}`, `{"t":"notify","notify":{"latest_cursor":"B"}}`} {
		if !c.handleNotificationControl([]byte(frame)) {
			t.Fatal(frame)
		}
	}
	if c.handleNotificationControl([]byte(`{"t":"result"}`)) || len(received) != 2 || received[0] != "A" || received[1] != "B" {
		t.Fatal(received)
	}
}
