//go:build !windows

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/mynetd/localapi"
)

// MYNET_UTC_BRIDGE_API=/absolute/path/to/mynet_api MYNET_UTCD_CHECK_BINARY=/absolute/path/to/utcd go test ./cmd/mynetd -run '^TestUTCBridgeLaravel$' -count=1
// Requires a sibling mynet_api checkout with Composer dev dependencies.
func TestUTCBridgeLaravel(t *testing.T) {
	bin := os.Getenv("MYNET_UTCD_CHECK_BINARY")
	api := os.Getenv("MYNET_UTC_BRIDGE_API")
	if api == "" {
		t.Skip("set MYNET_UTC_BRIDGE_API and MYNET_UTCD_CHECK_BINARY to enable the cross-repository test")
	}
	if bin == "" {
		t.Fatal("missing MYNET_UTCD_CHECK_BINARY")
	}
	home, err := os.MkdirTemp("/tmp", "utc-bridge-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(home)
	t.Setenv("MYNET_HOME", home)
	t.Setenv("MYNET_UTC_CONFIG", "")
	t.Setenv("MYNET_UTC_REFS", "")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	mgr := newUTCManager(ctx)
	csr, err := mgr.GenerateEnrollCSR("3764021915150630")
	if err != nil {
		t.Fatal(err)
	}

	response, err := os.CreateTemp(home, "response-")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Close()
	cmd := exec.CommandContext(ctx, "php", "vendor/bin/phpunit", "--filter", "test_agent_csr_and_config_bridge", "app/Modules/Utc/tests/Feature/UtcClientEnrollApiTest.php")
	cmd.Dir = api
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TMPDIR=" + home,
		"APP_ENV=testing", "APP_CONFIG_CACHE=" + filepath.Join(home, "config.php"),
		"DB_CONNECTION=sqlite", "DB_DATABASE=:memory:", "DB_URL=", "UTC_AGENT_BRIDGE=1",
	}
	cmd.Stdin = strings.NewReader(csr)
	cmd.ExtraFiles = []*os.File{response}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Laravel: %v %s", err, out)
	}
	if _, err = response.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	var payload struct {
		Bundle localapi.UTCEnrollInstallRequest
		Sync   localapi.UTCSyncRequest
	}
	if err = json.NewDecoder(response).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if _, err = mgr.InstallEnrollBundle(payload.Bundle); err != nil {
		t.Fatal(err)
	}

	// A loopback TLS peer must accept the installed certificate and local key.
	certs, err := filepath.Glob(filepath.Join(utcDirPath(), "bundle-*", "client.pem"))
	if err != nil || len(certs) != 1 {
		t.Fatal("expected one installed identity")
	}
	identity, err := tls.LoadX509KeyPair(certs[0], filepath.Join(utcDirPath(), "client.key"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(payload.Bundle.CAPEM)) {
		t.Fatal("invalid CA")
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	defer server.Close()
	client := server.Client()
	client.Timeout = 5 * time.Second
	client.Transport.(*http.Transport).TLSClientConfig.Certificates = []tls.Certificate{identity}
	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatal(resp.Status)
	}

	status, err := mgr.Sync(payload.Sync)
	if err != nil {
		t.Fatal(err)
	}
	if !status.Configured || len(status.Peers) != 1 {
		t.Fatal("missing configured peer")
	}
	conf, err := os.ReadFile(utcConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(conf), "edge_candidates=127.0.0.1:19448,127.0.0.1:19447\n") || !strings.Contains(string(conf), "edge_candidate_pins="+strings.Repeat("d", 64)+","+strings.Repeat("b", 64)+"\n") {
		t.Fatal("candidate or pin order changed")
	}
	if out, err := exec.CommandContext(ctx, bin, "--check", "--config", utcConfigPath()).CombinedOutput(); err != nil {
		t.Fatalf("utcd --check: %v %s", err, out)
	}
}
