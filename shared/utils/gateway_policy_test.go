package utils

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLiveGatewayManifest(t *testing.T) {
	port := os.Getenv("TEST_GATEWAY_PORT")
	if port == "" {
		t.Skip("isolated TLS harness")
	}
	ca, e := os.ReadFile(os.Getenv("TEST_GATEWAY_CA"))
	pool := x509.NewCertPool()
	if e != nil || !pool.AppendCertsFromPEM(ca) {
		t.Fatal("missing fixture CA")
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:"+port)
	}}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	proof, err := ProbeCandidate(context.Background(), hc, "cand.newself.example", "1000000000002005", 1)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(proof.Receipts)
	if f := os.Getenv("TEST_GATEWAY_RECEIPTS"); f != "" {
		if err = os.WriteFile(f, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ProbeCandidate(context.Background(), hc, "cand.newself.example", "1000000000002001", 1); err == nil {
		t.Error("wrong tenant accepted")
	}
	req, _ := http.NewRequest("GET", "https://gwmn.dsplat.com/v1/relay?path=/api/v1/system/zone-context", nil)
	resp, e := GatewayDo(&http.Client{Transport: tr, Timeout: 5 * time.Second}, req)
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	p, e := readPolicy()
	if e != nil || resp.StatusCode != 200 || p.Tenant != "1000000000002001" {
		t.Fatalf("status=%d tenant=%s err=%v", resp.StatusCode, p.Tenant, e)
	}
}

func TestPolicyPin(t *testing.T) {
	t.Setenv(envConfigHome, t.TempDir())
	t.Setenv("MYNET_GATEWAYS", "wss://gw.mynet.club/v1/node/connect")
	pub, key, _ := ed25519.GenerateKey(nil)
	if e := os.WriteFile(filepath.Join(confDir(), "gateway-policy.pub"), pub, 0600); e != nil {
		t.Fatal(e)
	}
	host := "gwmn.dsplat.com"
	signed := func(version, ttl int64) string {
		raw, _ := json.Marshal(endpointPolicy{"1", []string{host}, version, time.Now().Unix() + ttl})
		body := base64.RawURLEncoding.EncodeToString(raw)
		return body + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte("mynet.gateway.v1."+body)))
	}
	valid := signed(4, 3600)
	if e := PinGatewayPolicy(valid, host); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{valid + "X", signed(3, 3600), signed(5, -1)} {
		if PinGatewayPolicy(bad, host) == nil {
			t.Fatal("accepted invalid policy")
		}
	}
	if PinGatewayPolicy(valid, "gw.mynet.club") == nil {
		t.Fatal("wrong host")
	}
	g, _, e := ResolveGateways()
	if e != nil || len(g) != 1 || g[0] != "wss://gwmn.dsplat.com/v1/node/connect" {
		t.Fatal(g, e)
	}
	if e := os.WriteFile(policyPath(), []byte("broken"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, e := ResolveGateways(); e == nil {
		t.Fatal("fallback on corrupt policy")
	}
}

type deniedTransport struct{ t *testing.T }

func (d deniedTransport) RoundTrip(*http.Request) (*http.Response, error) {
	d.t.Fatal("request left the local client")
	return nil, errPolicy
}

func TestPolicyStopsFallbackAndExpiredCredentials(t *testing.T) {
	t.Setenv(envConfigHome, t.TempDir())
	pub, key, _ := ed25519.GenerateKey(nil)
	if e := os.WriteFile(filepath.Join(confDir(), "gateway-policy.pub"), pub, 0600); e != nil {
		t.Fatal(e)
	}
	hc := &http.Client{Transport: deniedTransport{t}}
	for _, tc := range []struct {
		host string
		ttl  int64
	}{
		{"https://gw.mynet.club", 3600}, {"http://gw.example.com", 3600}, {"https://gw.example.com", -30},
	} {
		raw, _ := json.Marshal(endpointPolicy{"1", []string{"gw.example.com"}, 3, time.Now().Unix() + tc.ttl})
		body := base64.RawURLEncoding.EncodeToString(raw)
		signed := body + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte("mynet.gateway.v1."+body)))
		if e := os.WriteFile(policyPath(), []byte(signed), 0600); e != nil {
			t.Fatal(e)
		}
		req, _ := http.NewRequest("POST", tc.host+"/v1/relay?path=/api/v1/auth/refresh-token", nil)
		if _, e := GatewayDo(hc, req); e == nil {
			t.Fatal("unsafe gateway accepted")
		}
	}
}

func TestLiveOwnerActivation(t *testing.T) {
	dir := os.Getenv("TEST_GATEWAY_OWNER_DIR")
	if dir == "" {
		t.Skip("isolated TLS harness")
	}
	t.Setenv(envConfigHome, dir)
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(os.Getenv("TEST_GATEWAY_CA"))
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		t.Fatal("missing fixture CA")
	}
	token, err := os.ReadFile(filepath.Join(dir, "test-session"))
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:"+os.Getenv("TEST_GATEWAY_PORT"))
	}}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, Timeout: 6 * time.Second}
	req, _ := http.NewRequest("POST", "https://gw.mynet.club/v1/relay?path=/api/v1/user/tenants/current/gateway/binding/activate", strings.NewReader(`{"expected_policy_version":1}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+string(token))
	req.Header.Set("X-Tenant-ID", "1000000000002005")
	resp, err := GatewayDo(hc, req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		var detail struct {
			Code string `json:"error_code"`
		}
		json.NewDecoder(resp.Body).Decode(&detail)
		t.Fatalf("activation status=%d code=%s", resp.StatusCode, detail.Code)
	}
	p, err := readPolicy()
	if err != nil || p.Tenant != "1000000000002005" || p.Version != 2 || p.Hosts[0] != "cand.newself.example" {
		t.Fatal("activation handoff failed")
	}
	req, _ = http.NewRequest("GET", "https://gw.mynet.club/v1/relay?path=/api/v1/system/zone-context", nil)
	if _, err = GatewayDo(&http.Client{Transport: deniedTransport{t}}, req); err == nil {
		t.Fatal("public fallback after activation")
	}
}
