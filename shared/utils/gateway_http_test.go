package utils

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http/httptest"

	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLiveGatewayDiscovery(t *testing.T) {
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
	if _, err := ProbeCandidate(context.Background(), hc, "cand.newself.example", "9007199254740991", 1); err == nil {
		t.Error("wrong tenant accepted")
	}
	req, _ := http.NewRequest("GET", "https://gwmn.dsplat.com/v1/relay?path=/api/v1/system/zone-context", nil)
	resp, e := GatewayDo(&http.Client{Transport: tr, Timeout: 5 * time.Second}, req)
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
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
}
func TestGatewayWithoutManifest(t *testing.T) {
	t.Setenv(envConfigHome, t.TempDir())
	t.Setenv("MYNET_GATEWAYS", "")
	if err := os.WriteFile(filepath.Join(confDir(), "gateway-policy.json"), []byte("obsolete"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := UpdateGatewayFromInput("tenant.example"); err != nil {
		t.Fatal(err)
	}
	list, _, err := ResolveGateways()
	if err != nil || len(list) != 1 || list[0] != "wss://tenant.example/v1/node/connect" {
		t.Fatal(list, err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-MyNet-Policy-Client") != "" {
			t.Error("unexpected policy header")
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/", 302)
			return
		}
		w.Header().Set("X-MyNet-Gateway-Policy", "obsolete")
	}))
	defer server.Close()
	req, _ := http.NewRequest("GET", server.URL, nil)
	resp, err := GatewayDo(server.Client(), req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	req.URL.Path = "/redirect"
	if _, err := GatewayDo(server.Client(), req); err == nil {
		t.Fatal("redirect accepted")
	}
}
