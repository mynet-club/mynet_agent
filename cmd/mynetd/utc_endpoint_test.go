package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/utc/endpoint"
	"github.com/mynet-club/mynet_agent/mynetd/localapi"
)

func TestEnsureUTCRefsAutoDiscoversSiblingFiles(t *testing.T) {
	home, err := os.MkdirTemp("/tmp", "mnutc*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	t.Setenv("MYNET_HOME", home)

	utcDir := filepath.Join(home, "conf", "utc")
	if err := os.MkdirAll(utcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"identity.ref", "trust.ref", "material.ref"} {
		if err := os.WriteFile(filepath.Join(utcDir, name), []byte("placeholder=1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	refsPath := filepath.Join(utcDir, "utcd.refs")
	refs, err := ensureUTCRefs(refsPath)
	if err != nil {
		t.Fatalf("ensureUTCRefs failed: %v", err)
	}
	if refs.IdentityRef != filepath.Join(utcDir, "identity.ref") {
		t.Fatalf("unexpected identity_ref: %s", refs.IdentityRef)
	}
	if refs.TrustRef != filepath.Join(utcDir, "trust.ref") {
		t.Fatalf("unexpected trust_ref: %s", refs.TrustRef)
	}
	if refs.MaterialRef != filepath.Join(utcDir, "material.ref") {
		t.Fatalf("unexpected material_ref: %s", refs.MaterialRef)
	}
	if refs.StateDir != filepath.Join(home, "state", "utc") {
		t.Fatalf("unexpected state_dir: %s", refs.StateDir)
	}
	if !utcFileExists(refsPath) {
		t.Fatalf("expected %s to be created", refsPath)
	}
}

func TestEnsureUTCRefsMissingReturnsActionableError(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)

	refsPath := filepath.Join(home, "conf", "utc", "utcd.refs")
	_, err := ensureUTCRefs(refsPath)
	if err == nil || !strings.Contains(err.Error(), "identity.ref") {
		t.Fatalf("expected actionable missing refs error, got: %v", err)
	}
}

func TestUTCEnrollGenerateCSRAndInstallBundle(t *testing.T) {
	home, err := os.MkdirTemp("/tmp", "mnenroll*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	t.Setenv("MYNET_HOME", home)

	mgr := newUTCManager(context.Background())
	csrPEM, err := mgr.GenerateEnrollCSR("3764021915150630")
	if err != nil {
		t.Fatalf("GenerateEnrollCSR failed: %v", err)
	}
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		t.Fatalf("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificateRequest: %v", err)
	}
	if csr.Subject.CommonName != "utc-node-3764021915150630" {
		t.Fatalf("unexpected CN: %s", csr.Subject.CommonName)
	}

	// Self-sign a test CA and sign the CSR
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test UTC CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))

	clientTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      csr.Subject,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTmpl, caTmpl, csr.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	clientPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER}))

	hexA := strings.Repeat("a", 64)
	hexB := strings.Repeat("b", 64)
	hexC := strings.Repeat("c", 64)
	hexD := strings.Repeat("d", 64)

	req := localapi.UTCEnrollInstallRequest{
		CertificatePEM: clientPEM,
		CAPEM:          caPEM,
		Trust:          localapi.UTCEnrollTrust{CorePublicKey: hexA},
		Material: localapi.UTCEnrollMaterial{
			URL:              "47.96.120.251:19447",
			ServerPin:        hexB,
			EdgePin:          hexB,
			CoreTicketPublic: hexA,
			Issuer:           "utc-core-prod",
			KeyID:            "k1",
			RelayPin:         hexC,
			RelayPublic:      hexD,
		},
	}
	st, err := mgr.InstallEnrollBundle(req)
	if err != nil {
		t.Fatalf("InstallEnrollBundle failed: %v", err)
	}
	if !st.RefsReady {
		t.Fatalf("expected RefsReady=true after InstallEnrollBundle")
	}

	// Verify Sync now succeeds end-to-end and produces utcd.conf!
	st2, err := mgr.Sync(localapi.UTCSyncRequest{
		EdgeCandidates:    []string{"47.96.120.251:19447", "[2001:db8::1]:19447"},
		EdgeCandidatePins: []string{hexB, hexD},
		Peers: []localapi.UTCSyncPeer{
			{Name: "peer_1", TransportID: 1234567890},
		},
	})
	if err != nil {
		t.Fatalf("Sync after InstallEnrollBundle failed: %v", err)
	}
	if !st2.Configured || len(st2.Peers) != 1 {
		t.Fatalf("unexpected status after Sync: %+v", st2)
	}

	if bin := os.Getenv("MYNET_UTCD_CHECK_BINARY"); bin != "" {
		if out, err := exec.Command(bin, "--check", "--config", utcConfigPath()).CombinedOutput(); err != nil {
			t.Fatalf("utcd --check: %v %s", err, out)
		}
	}
	wrong := req
	wrong.CertificatePEM = caPEM
	if _, err := mgr.InstallEnrollBundle(wrong); err == nil {
		t.Fatal("foreign identity accepted")
	}
	before, err := os.ReadFile(utcConfigPath())
	if err != nil || !strings.Contains(string(before), "edge_candidate_pins="+hexB+","+hexD+"\n") {
		t.Fatalf("missing Ctrl pins: %v", err)
	}
	_, err = mgr.Sync(localapi.UTCSyncRequest{EdgeCandidates: []string{"host:1", "host:2"}, EdgeCandidatePins: []string{hexB}, Peers: []localapi.UTCSyncPeer{{Name: "peer_1", TransportID: 1234567890}}})
	if err == nil {
		t.Fatal("partial Ctrl pin set accepted")
	}
	after, err := os.ReadFile(utcConfigPath())
	if err != nil || string(before) != string(after) {
		t.Fatal("failed sync changed active configuration")
	}

	refsPath := utcRefsPath()
	old, err := os.ReadFile(refsPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("failed generation preserves active refs", func(t *testing.T) {
		t.Setenv("MYNET_UTC_REFS", refsPath)
		t.Setenv("MYNET_HOME", filepath.Join(home, strings.Repeat("a", 90)))
		if _, err := mgr.InstallEnrollBundle(req); err == nil || !strings.Contains(err.Error(), "state_dir") {
			t.Fatalf("expected invalid state_dir: %v", err)
		}
		got, err := os.ReadFile(refsPath)
		if err != nil || string(got) != string(old) {
			t.Fatal("failed install replaced active manifest")
		}
		dirs, err := filepath.Glob(filepath.Join(filepath.Dir(refsPath), "bundle-*"))
		if err != nil || len(dirs) != 1 {
			t.Fatalf("unexpected generations: %v", dirs)
		}
	})
	if err := os.WriteFile(refsPath, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if st := mgr.Status(); st.RefsReady || st.Configured {
		t.Fatal("broken refs bypass registration")
	}
	st, err = mgr.InstallEnrollBundle(req)
	if err != nil || !st.RefsReady || st.Configured {
		t.Fatalf("new generation must require sync: %+v %v", st, err)
	}
	st, err = mgr.Sync(localapi.UTCSyncRequest{EdgeCandidates: []string{"47.96.120.251:19447"}, Peers: []localapi.UTCSyncPeer{{Name: "peer_1", TransportID: 1234567890}}})
	if err != nil || !st.Configured || !st.RefsReady {
		t.Fatalf("recovery failed: %+v %v", st, err)
	}
}

func TestUTCManagerFailedSpawnIsNotRunning(t *testing.T) {
	m, _ := setupUTCActionFixture(t, []endpoint.PeerSummary{{Name: "peer_102", TransportID: 102}})
	home := os.Getenv("MYNET_HOME")
	t.Setenv("MYNET_PREFIX", home)
	m.statePath = filepath.Join(home, "toggle.json")
	if err := os.MkdirAll(filepath.Dir(utcBinaryPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	// A regular but non-executable file passes the installation check.
	if err := os.WriteFile(utcBinaryPath(), []byte("invalid executable"), 0o600); err != nil {
		t.Fatal(err)
	}
	stateDir := m.Status().StateDir
	if stateDir != filepath.Join(home, "state", "utc") {
		t.Fatal("expected isolated state directory")
	}
	if err := os.Remove(stateDir); err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	for attempt := 0; attempt < 2; attempt++ {
		status, err := m.SetEnabled(true)
		if err != nil || !status.Enabled || status.Running {
			t.Fatalf("attempt %d: enabled=%t running=%t err=%v", attempt, status.Enabled, status.Running, err)
		}
		// ensureStateDir runs inside the supervisor immediately before Start.
		// Require the supervisor to have actually entered the launch loop.
		deadline := time.Now().Add(time.Second)
		for {
			if _, err := os.Stat(stateDir); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("supervisor did not enter launch loop")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	m.mu.Lock()
	supervising, pid := m.endpointStop != nil, m.childPID
	m.mu.Unlock()
	if !supervising || pid != 0 || m.Status().Running {
		t.Fatal("failed start reported a live child or lost the retry loop")
	}
	if status, err := m.SetEnabled(false); err != nil || status.Enabled || status.Running {
		t.Fatalf("disable during retry: enabled=%t running=%t err=%v", status.Enabled, status.Running, err)
	}
}
