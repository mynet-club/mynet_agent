package provision

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/utc/enrollment"
)

func TestUTCFreshOpen(t *testing.T) {
	base := "/tmp"
	if runtime.GOOS == "windows" {
		base = os.TempDir()
	}
	dir, err := os.MkdirTemp(base, "utc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	host := enrollment.FileIdentity{StateDir: dir, Node: "101"}
	makeCA := func(name string) (*x509.Certificate, *ecdsa.PrivateKey, string) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		ca := &x509.Certificate{Subject: pkix.Name{CommonName: name}, SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return ca, key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	_, _, outer := makeCA("service")
	ca, key, inner := makeCA("node")
	trust := outer
	enrolls := 0
	c := Client{Node: host.Node, Current: func() bool { return true }, Call: func(method, path string, body any) ([]byte, int, error) {
		var data any
		switch method + " " + path {
		case "POST /api/v1/utc/client-enroll":
			enrolls++
			block, _ := pem.Decode([]byte(body.(map[string]string)["csr_pem"]))
			csr, err := x509.ParseCertificateRequest(block.Bytes)
			if err != nil || csr.CheckSignature() != nil {
				t.Fatal("CSR")
			}
			leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: csr.Subject, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
			der, err := x509.CreateCertificate(rand.Reader, leaf, ca, csr.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}
			pin := strings.Repeat("a", 64)
			data = map[string]any{"node_id": "101", "transport_id": "101", "ca_pem": trust, "certificate_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), "trust": enrollment.UTCEnrollTrust{CorePublicKey: pin}, "material": enrollment.UTCEnrollMaterial{URL: "localhost:19447", ServerPin: pin, EdgePin: pin, CoreTicketPublic: pin, RelayPin: pin, RelayPublic: pin, Issuer: "test", KeyID: "test"}}
		case "PUT /api/v1/utc/acceleration/101":
			data = Effective{ID: "101", Enabled: true}
		case "POST /api/v1/utc/pair-requests":
			data = map[string]bool{"provisioned": true}
		case "GET /api/v1/utc/client-config?node_id=101":
			data = Topology{Node: "101", Transport: "101", Peers: []Peer{{Name: "peer", ID: 102}}}
		default:
			t.Fatal(path)
		}
		raw, err := json.Marshal(map[string]any{"success": true, "data": data})
		return raw, 200, err
	}}
	if _, err := c.Open(host, "102"); err == nil {
		t.Fatal("missing node CA accepted")
	}
	if ready, _ := host.Ready(); ready {
		t.Fatal("invalid chain installed")
	}
	trust += inner
	for i := 0; i < 2; i++ {
		cfg, err := c.Open(host, "102")
		if err != nil || len(cfg.Peers) != 1 || cfg.Peers[0].ID != 102 {
			t.Fatalf("open: %v", err)
		}
	}
	if enrolls != 2 {
		t.Fatal("repeated enrollment")
	}
}
