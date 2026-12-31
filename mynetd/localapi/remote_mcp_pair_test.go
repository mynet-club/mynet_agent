package localapi

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/mynet-club/mynet_agent/shared/upgradeprotocol"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type remotePairConn struct {
	net.Conn
	source string
}

func (c remotePairConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP(c.source), Port: 45678}
}

type remotePairListener struct {
	net.Listener
	source string
}

func (l remotePairListener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e != nil {
		return nil, e
	}
	return remotePairConn{c, l.source}, nil
}

func TestRemoteMCPRealServerPairEndToEnd(t *testing.T) {
	const sourceID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const targetID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	const session = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	const sourceIP = "10.77.0.1"
	const targetIP = "10.77.0.2"
	var mu sync.Mutex
	grant := remoteGrant{Source: sourceID, Target: targetID, SourceIP: sourceIP, TargetIP: targetIP, Expires: time.Now().Add(3 * time.Minute).Unix(), Upgrade: true}
	planID := strings.Repeat("d", 64)
	approved := false
	consumed := false
	queued := 0
	receipt := false
	exchange := func(_ context.Context, raw []byte) ([]byte, error) {
		var req map[string]string
		if json.Unmarshal(raw, &req) != nil {
			return nil, errRemote
		}
		mu.Lock()
		defer mu.Unlock()
		if req["session"] != session {
			return nil, errRemote
		}
		switch req["action"] {
		case "bind":
			grant.ClientPin = req["pin"]
		case "claim":
		case "ready":
			grant.ServerPin = req["pin"]
		case "check":
		case "consume":
			if !approved || consumed || req["plan"] != planID {
				return nil, errRemote
			}
			consumed = true
		case "receipt":
			if req["plan"] != planID || req["phase"] != "queued" || req["version"] != "v-target" {
				return nil, errRemote
			}
			receipt = true
			return []byte(`{}`), nil
		default:
			return nil, errRemote
		}
		b, _ := json.Marshal(grant)
		return b, nil
	}
	sourceCtx, stopSource := context.WithCancel(context.Background())
	defer stopSource()
	targetCtx, stopTarget := context.WithCancel(context.Background())
	defer stopTarget()
	source := NewServer(Config{Token: "pair-token"})
	target := NewServer(Config{Token: "target-token"})
	_ = source.AttachRemoteMCP(sourceCtx, sourceID, func() bool { return true }, func() bool { return true }, exchange)
	targetCmd := target.AttachRemoteMCP(targetCtx, targetID, func() bool { return true }, func() bool { return true }, exchange)
	virtual, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer virtual.Close()
	target.remoteMCP.Load().link.listen = func(network, address string) (net.Listener, error) {
		if address != net.JoinHostPort(targetIP, "8096") {
			return nil, fmt.Errorf("unexpected virtual listen %s", address)
		}
		return remotePairListener{virtual, sourceIP}, nil
	}
	source.remoteMCP.Load().link.dial = func(ctx context.Context, src, network, address string) (net.Conn, error) {
		if src != sourceIP || address != net.JoinHostPort(targetIP, "8096") {
			return nil, fmt.Errorf("unexpected virtual dial %s %s", src, address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, virtual.Addr().String())
	}
	target.Ops = func(argv []string) (any, error) {
		if len(argv) > 0 && argv[0] == "node-status" {
			return map[string]any{"stdout": `{"identity":"target-only"}`}, nil
		}
		return map[string]any{"stdout": `{"identity":"target-only"}`}, nil
	}
	target.UpgradeStatus = func() UpgradeStatusResponse {
		return UpgradeStatusResponse{Channel: "beta", CurrentVersion: "v-target"}
	}
	target.UpgradePlan = func(channel, pkg string) (any, error) {
		return map[string]any{"plan_id": planID, "requested_package": pkg, "channel": channel, "generation": "generation-1", "strategy": "components", "expires_at": time.Now().Add(time.Minute), "changes": []map[string]string{{"package": pkg, "from": "v1", "to": "v2"}}}, nil
	}
	target.UpgradeStatusV2 = func(context.Context) (any, bool, error) {
		return map[string]any{"idempotency_key": remoteUpgradeKey(session), "plan_id": planID, "phase": "queued"}, true, nil
	}
	target.UpgradeExecuteV2 = func(_ context.Context, _ string, req upgradeprotocol.ExecuteRequest) (any, error) {
		mu.Lock()
		defer mu.Unlock()
		if !consumed || req.Key != remoteUpgradeKey(session) || !req.Confirmed {
			return nil, errRemote
		}
		queued++
		return map[string]any{"phase": "queued"}, nil
	}
	sourceHTTP := httptest.NewServer(source.mux)
	defer sourceHTTP.Close()
	post := func(action, handle string, rpc json.RawMessage) (int, string) {
		body, _ := json.Marshal(map[string]any{"Action": action, "Session": session, "Handle": handle, "Target": targetID, "RPC": rpc})
		req, err := http.NewRequest(http.MethodPost, sourceHTTP.URL+"/api/v1/remote-mcp", strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", sourceHTTP.URL)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: AuthCookieName, Value: source.Token()})
		resp, err := sourceHTTP.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(data)
	}
	code, body := post("bind", "", nil)
	if code != 200 {
		t.Fatalf("bind status=%d %s", code, body)
	}
	var bound struct {
		Handle string `json:"handle"`
	}
	if json.Unmarshal([]byte(body), &bound) != nil || bound.Handle == "" {
		t.Fatalf("bind response %s", body)
	}
	call := func(action, handle, rpc string) (int, string) { return post(action, handle, json.RawMessage(rpc)) }
	if err := targetCmd(context.Background(), "mynet.mcp.enable", session); err != nil {
		t.Fatalf("enable: %v", err)
	}
	code, body = call("rpc", bound.Handle, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
	if code != 200 || !strings.Contains(body, "run_upgrade") {
		t.Fatalf("tools/list %d %s", code, body)
	}
	code, body = call("rpc", bound.Handle, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_local_status","arguments":{}}}`)
	if code != 200 || !strings.Contains(body, "target-only") {
		t.Fatalf("target status %d %s", code, body)
	}
	code, body = call("rpc", bound.Handle, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_upgrade","arguments":{}}}`)
	if code != 200 || !strings.Contains(body, planID) || queued != 0 {
		t.Fatalf("upgrade preview %d %s queued=%d", code, body, queued)
	}
	code, body = call("rpc", bound.Handle, `{"jsonrpc":"2.0","id":4,"method":"mynet/upgrade/confirm","params":{"plan_id":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"}}`) // GUARD-OK RPC method name, not mynet/upgrade import
	if code != 200 || !strings.Contains(body, "error") || queued != 0 {
		t.Fatalf("unapproved confirm %d %s queued=%d", code, body, queued)
	}
	mu.Lock()
	approved = true
	mu.Unlock()
	code, body = call("rpc", bound.Handle, `{"jsonrpc":"2.0","id":5,"method":"mynet/upgrade/confirm","params":{"plan_id":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"}}`) // GUARD-OK RPC method name, not mynet/upgrade import
	if code != 200 || !strings.Contains(body, "submitted") || queued != 1 {
		t.Fatalf("approved confirm %d %s queued=%d", code, body, queued)
	}
	if err := targetCmd(context.Background(), "mynet.mcp.receipt", session); err != nil {
		t.Fatalf("receipt: %v", err)
	}
	mu.Lock()
	gotReceipt := receipt
	mu.Unlock()
	if !gotReceipt {
		t.Fatal("receipt not observed")
	}
	if err := targetCmd(context.Background(), "mynet.mcp.disable", session); err != nil {
		t.Fatalf("disable: %v", err)
	}
	code, body = call("rpc", bound.Handle, `{"jsonrpc":"2.0","id":6,"method":"tools/list","params":{}}`)
	if code == 200 {
		t.Fatalf("call accepted after disable: %s", body)
	}
}
