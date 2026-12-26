package localapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/utils"
)

func TestRecoveryRejectsUnknownOperation(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/v1/config/gateway/recovery", bytes.NewBufferString(`{"tenant_id":"123","operation":"login","email":"x","password":"x"}`))
	recoveryHandler(nil)(rec, req)
	if rec.Code != 400 {
		t.Fatal(rec.Code)
	}
}

func TestLiveGatewayRecovery(t *testing.T) {
	port := os.Getenv("TEST_GATEWAY_RECOVERY_PORT")
	if port == "" {
		t.Skip("isolated TLS harness")
	}
	roots := x509.NewCertPool()
	pem, e := os.ReadFile(os.Getenv("TEST_GATEWAY_CA"))
	if e != nil || !roots.AppendCertsFromPEM(pem) {
		t.Fatal("missing test CA")
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "console.mynet.club:443" {
			t.Error("unexpected destination")
			return nil, context.Canceled
		}
		return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:"+port)
	}}
	defer tr.CloseIdleConnections()
	raw, e := os.ReadFile(os.Getenv("TEST_RECOVERY_INPUT"))
	if e != nil {
		t.Fatal(e)
	}
	var in recoveryInput
	if json.Unmarshal(raw, &in) != nil {
		t.Fatal("invalid fixture")
	}
	if in.Operation == "repair" {
		probeTransport := tr.Clone()
		probeTransport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != "cand.newself.example:443" {
				t.Fatal("unexpected candidate")
			}
			return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:"+os.Getenv("TEST_GATEWAY_CANDIDATE_PORT"))
		}
		defer probeTransport.CloseIdleConnections()
		proof, err := utils.ProbeCandidate(context.Background(), &http.Client{Transport: probeTransport}, "cand.newself.example", in.Tenant, in.Version)
		if err != nil {
			t.Fatal(err)
		}
		in.Receipts = proof.Receipts
	}
	for _, action := range []string{"status", in.Operation} {
		in.Operation = action
		data, _ := json.Marshal(in)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/api/v1/config/gateway/recovery", bytes.NewReader(data))
		recoveryHandler(tr)(rec, req)
		var envelope struct {
			Data recoveryState `json:"data"`
		}
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &envelope) != nil || envelope.Data.Status != map[string]string{"status": "suspended", "unbind": "pending", "repair": "active"}[action] {
			t.Fatalf("%s status=%d binding=%s", action, rec.Code, envelope.Data.Status)
		}
	}
}
