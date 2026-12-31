package localapi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"

	"github.com/mynet-club/mynet_agent/shared/logger"
	"strings"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/shared/upgradeprotocol"
)

func TestRemoteMCPPinnedTLSAndWhitelist(t *testing.T) {
	serverCert, serverPin, err := remoteCertificate()
	if err != nil {
		t.Fatal(err)
	}
	clientCert, clientPin, err := remoteCertificate()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = remoteTLS(serverCert, clientPin, true)
	server.StartTLS()
	defer server.Close()
	tr := &http.Transport{TLSClientConfig: remoteTLS(clientCert, serverPin, false)}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Get(server.URL)
	if err != nil {
		t.Fatalf("matching pins rejected: %v", err)
	}
	resp.Body.Close()
	badCert, _, err := remoteCertificate()
	if err != nil {
		t.Fatal(err)
	}
	bad := &http.Transport{TLSClientConfig: remoteTLS(badCert, strings.Repeat("0", 64), false)}
	defer bad.CloseIdleConnections()
	if _, err := (&http.Client{Transport: bad}).Get(server.URL); err == nil {
		t.Fatal("wrong server pin accepted")
	}
	// The server must reject a valid TLS client certificate whose authenticated
	// management-channel client pin does not match.
	clientPinServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	clientPinServer.TLS = remoteTLS(serverCert, strings.Repeat("0", 64), true)
	clientPinServer.StartTLS()
	defer clientPinServer.Close()
	correctServerPinClient := &http.Transport{TLSClientConfig: remoteTLS(clientCert, serverPin, false)}
	defer correctServerPinClient.CloseIdleConnections()
	if _, err := (&http.Client{Transport: correctServerPinClient}).Get(clientPinServer.URL); err == nil {
		t.Fatal("wrong client pin accepted")
	}

	now := time.Now().Unix()
	g := remoteGrant{Source: "src", Target: "dst", SourceIP: "10.1.0.1", TargetIP: "10.1.0.2", ClientPin: clientPin, ServerPin: serverPin, Expires: now + 120}
	s := NewServer(Config{})
	l := &remoteListener{grant: g, node: &remoteNode{api: s}}
	listed := l.tools()
	for _, d := range listed {
		if d.Name == "remote_upgrade" {
			t.Fatal("legacy remote upgrade leaked into remote allowlist")
		}
	}
	for _, req := range []mcpRPCRequest{
		{JSONRPC: "2.0", ID: json.RawMessage(`1`), Method: "tools/call", Params: json.RawMessage(`{"name":"run_upgrade","arguments":{}}`)},
		{JSONRPC: "2.0", ID: json.RawMessage(`2`), Method: "tools/call", Params: json.RawMessage(`{"name":"get_local_status","arguments":{"target":"evil"}}`)},
		{JSONRPC: "2.0", ID: json.RawMessage(`3`), Method: "tools/call", Params: json.RawMessage(`{"name":"run_upgrade","arguments":{},"action_id":"evil"}`)},
	} {
		if got := l.dispatch(context.Background(), req); got.Error == nil {
			t.Fatalf("malicious/unknown args accepted: %#v", req)
		}
	}
	l.grant.Expires = now - 1
	l.node = &remoteNode{api: NewServer(Config{}), current: func() bool { return true }, allowed: func() bool { return true }, exchange: func(context.Context, []byte) ([]byte, error) { return nil, errRemote }}
	l.node.inbound = l
	req := httptest.NewRequest(http.MethodPost, "https://10.1.0.2:8096/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_local_status","arguments":{}}}`))
	req.RemoteAddr = "10.1.0.1:12345"
	req.Host = "10.1.0.2:8096"
	req.TLS = &tls.ConnectionState{}
	rec := httptest.NewRecorder()
	l.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expired grant allowed tool invocation: %d", rec.Code)
	}
}

func TestRemoteMCPV2PreviewIsReadOnlyAndReceiptKeyIsBound(t *testing.T) {
	// A remote grant can expose only a preview. A confirmation is accepted once
	// after matching plan approval, and status callbacks are tied to this session.
	s := NewServer(Config{})
	planID := strings.Repeat("b", 64)
	calls := 0
	statusKey := remoteUpgradeKey(strings.Repeat("a", 64))
	s.UpgradeStatus = func() UpgradeStatusResponse { return UpgradeStatusResponse{Channel: "beta", CurrentVersion: "v1"} }
	s.UpgradePlan = func(channel, pkg string) (any, error) {
		return map[string]any{"plan_id": planID, "requested_package": pkg, "channel": channel, "generation": "g1", "strategy": "components", "expires_at": time.Now().Add(time.Minute), "changes": []map[string]string{{"package": "mynet-agent", "from": "v1", "to": "v2"}}}, nil
	}
	s.UpgradeStatusV2 = func(context.Context) (any, bool, error) {
		return map[string]string{"idempotency_key": statusKey, "plan_id": planID, "phase": "queued"}, true, nil
	}
	s.UpgradeExecuteV2 = func(_ context.Context, _ string, req upgradeprotocol.ExecuteRequest) (any, error) {
		calls++
		if req.Key != statusKey || !req.Confirmed {
			t.Fatalf("bad execution request: %#v", req)
		}
		return nil, nil
	}
	g := remoteGrant{Source: "src", Target: "dst", SourceIP: "10.1.0.1", TargetIP: "10.1.0.2", ClientPin: strings.Repeat("c", 64), ServerPin: strings.Repeat("d", 64), Expires: time.Now().Unix() + 600, Upgrade: true}
	var approved string
	consumed := false
	n := &remoteNode{api: s, id: "dst", current: func() bool { return true }, allowed: func() bool { return true }, exchange: func(_ context.Context, raw []byte) ([]byte, error) {
		var m map[string]string
		_ = json.Unmarshal(raw, &m)
		if m["action"] == "consume" {
			if m["plan"] != approved || consumed {
				return nil, errRemote
			}
			consumed = true
		}
		if m["action"] == "receipt" && m["plan"] != planID {
			return nil, errRemote
		}
		return json.Marshal(g)
	}}
	l := &remoteListener{node: n, session: strings.Repeat("a", 64), grant: g}
	n.inbound = l
	plan, err := l.plan()
	if err != nil || plan.ID != planID || calls != 0 {
		t.Fatalf("preview caused write or failed: %#v %v calls=%d", plan, err, calls)
	}
	// An unapproved plan is rejected before queueing.
	wire, _ := json.Marshal(map[string]any{"plan_id": planID})
	rpc := mcpRPCRequest{JSONRPC: "2.0", ID: json.RawMessage(`1`), Method: "mynet/upgrade/confirm", Params: wire} // GUARD-OK RPC method name, not mynet/upgrade import
	if got := l.dispatch(context.Background(), rpc); got.Error == nil || calls != 0 {
		t.Fatalf("unapproved upgrade was accepted: %#v calls=%d", got, calls)
	}
	// Confirmation is reachable only after the server has approved the exact plan.
	approved = planID
	if got := l.dispatch(context.Background(), rpc); got.Error != nil || calls != 1 {
		t.Fatalf("approved consume failed: %#v calls=%d", got, calls)
	}
	if got := l.dispatch(context.Background(), rpc); got.Error == nil || calls != 1 {
		t.Fatalf("replay was not rejected: %#v calls=%d", got, calls)
	}
	if err := n.reportUpgrade(context.Background(), l.session); err != nil {
		t.Fatalf("matching receipt rejected: %v", err)
	}
	s.UpgradeStatusV2 = func(context.Context) (any, bool, error) {
		return map[string]string{"idempotency_key": strings.Repeat("0", 64), "plan_id": planID, "phase": "queued"}, true, nil
	}
	if err := n.reportUpgrade(context.Background(), l.session); err == nil {
		t.Fatal("foreign receipt key accepted")
	}
	n.current = func() bool { return false }
	if err := n.reportUpgrade(context.Background(), l.session); err == nil {
		t.Fatal("receipt accepted after session ended")
	}
}

func TestRemoteMCPReadOnlyHTTPCallIsAuditedWithoutRawRPC(t *testing.T) {
	old := logger.GlobalRing()
	ring := logger.NewRing(16)
	logger.SetRing(ring)
	defer logger.SetRing(old)
	s := NewServer(Config{})
	g := remoteGrant{Source: "src", Target: "dst", SourceIP: "10.2.0.1", TargetIP: "10.2.0.2", ClientPin: strings.Repeat("a", 64), ServerPin: strings.Repeat("b", 64), Expires: time.Now().Unix() + 120}
	n := &remoteNode{api: s, id: "dst", current: func() bool { return true }, allowed: func() bool { return true }, exchange: func(context.Context, []byte) ([]byte, error) { return json.Marshal(g) }}
	l := &remoteListener{node: n, session: strings.Repeat("c", 64), grant: g}
	n.inbound = l
	body := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_local_status","arguments":{}}}`
	req := httptest.NewRequest(http.MethodPost, "https://10.2.0.2:8096/mcp", strings.NewReader(body))
	req.RemoteAddr = net.JoinHostPort(g.SourceIP, "12345")
	req.Host = net.JoinHostPort(g.TargetIP, "8096")
	req.TLS = &tls.ConnectionState{}
	rec := httptest.NewRecorder()
	l.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"jsonrpc":"2.0"`) {
		t.Fatalf("read-only remote MCP request failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	entries := ring.Recent(0)
	if len(entries) != 1 || entries[0].Msg != "remote_mcp" || !strings.Contains(entries[0].Attrs, "operation=get_local_status") || !strings.Contains(entries[0].Attrs, "failed=false") {
		t.Fatalf("missing safe audit record: %#v", entries)
	}
	if strings.Contains(entries[0].Attrs, body) {
		t.Fatal("audit record contains raw RPC payload")
	}
}
