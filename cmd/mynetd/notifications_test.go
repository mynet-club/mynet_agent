package main

import (
	"strings"
	"sync/atomic"
	"time"

	"github.com/mynet-club/mynet_agent/gateway"
	"github.com/mynet-club/mynet_agent/mynetd/lifecycle"
	"github.com/mynet-club/mynet_agent/mynetd/transport"

	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSignedHeartbeatReconcilesMissedNotifications(t *testing.T) {
	ident, err := loadNodeIdentity(writeConf(t, validConf()))
	if err != nil {
		t.Fatal(err)
	}
	send, sign, err := heartbeatBodies(ident.nodeID, metricsFixture)
	if err != nil {
		t.Fatal(err)
	}
	for _, response := range []string{`{"observed_ip":"127.0.0.1","notify":{"unread_count":1}}`, `{"observed_ip":"127.0.0.1","notify":{"unread_count":0}}`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Node-Signature") == "" || r.URL.Query().Get("path") != "/api/v1/node/heartbeat" {
				t.Error("missing signed heartbeat")
			}
			io.WriteString(w, response)
		}))
		var got json.RawMessage
		bc := &backClient{relayBase: srv.URL + "/v1/relay", id: ident, hc: srv.Client(), onNotify: func(raw json.RawMessage) { got = raw }}
		ip, err := bc.reportHeartbeatWithObserved(context.Background(), send, sign)
		srv.Close()
		var want struct{ Notify json.RawMessage }
		if json.Unmarshal([]byte(response), &want) != nil || err != nil || ip != "127.0.0.1" || string(got) != string(want.Notify) {
			t.Fatalf("%s %s %v", ip, got, err)
		}
	}
}

// Reconnect without a new WS hint: only the signed HTTP response can clear the badge.
func TestNotificationReconnectReconcilesWithoutPush(t *testing.T) {
	ident, err := loadNodeIdentity(writeConf(t, validConf()))
	if err != nil {
		t.Fatal(err)
	}
	send, sign, err := heartbeatBodies(ident.nodeID, metricsFixture)
	if err != nil {
		t.Fatal(err)
	}
	var pending atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Node-Signature") == "" || r.URL.Query().Get("path") != "/api/v1/node/heartbeat" {
			t.Error("expected signed heartbeat")
		}
		json.NewEncoder(w).Encode(map[string]any{"notify": map[string]int32{"unread_count": pending.Load()}})
	}))
	defer backend.Close()
	gatewayServer := gateway.NewServer("", "")
	ws := httptest.NewServer(gatewayServer.Handler())
	defer ws.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	session := lifecycle.NewSession(ctx, func() bool { return true })
	defer session.Stop()
	inbox := newInboxWake()
	counts := make(chan int, 8)
	bc := &backClient{relayBase: backend.URL + "/v1/relay", id: ident, hc: backend.Client(), onNotify: func(raw json.RawMessage) {
		var summary struct {
			Count int `json:"unread_count"`
		}
		if err := json.Unmarshal(raw, &summary); err != nil {
			t.Error(err)
			return
		}
		counts <- summary.Count
	}}
	control := lifecycle.Control{Session: session, Before: func(context.Context) { inbox.signal() }, Refresh: func(context.Context) {}, Other: inbox.events(func(string, map[string]string) { t.Error("unexpected event") })}
	cli, err := control.Socket(ident.nodeID, []string{"ws" + strings.TrimPrefix(ws.URL, "http") + "/v1/node/connect"}, transport.Handlers{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		session.RunControl(cli, false, inbox.wake, func(ctx context.Context) {
			if err := bc.reportHeartbeat(ctx, send, sign); err != nil && ctx.Err() == nil {
				t.Error(err)
			}
		})
	}()
	defer func() { session.Cancel(); <-done }()
	expect := func(want int) {
		t.Helper()
		select {
		case got := <-counts:
			if got != want {
				t.Fatalf("count=%d want=%d", got, want)
			}
		case <-ctx.Done():
			t.Fatal("missing reconciliation", want)
		}
	}
	expect(0)
	reg := gatewayServer.Registry()
	if !reg.MarkVerified(ident.nodeID) {
		t.Fatal("missing WS connection")
	}
	pending.Store(1)
	if err := reg.Notify(ctx, ident.nodeID, "notify", map[string]string{"version": "one"}); err != nil {
		t.Fatal(err)
	}
	expect(1)
	first, ok := reg.Get(ident.nodeID)
	if !ok {
		t.Fatal("connection lost before disconnect")
	}
	first.Close()
	pending.Store(0)
	expect(0)
	if latest, ok := reg.Get(ident.nodeID); !ok || latest == first {
		t.Fatal("expected a new connection")
	}
}
