package mynet

import (
	"encoding/json"
	"github.com/mynet-club/mynet_agent/mynet/keys"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type claimTransport func(*http.Request) (*http.Response, error)

func (f claimTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestClaimReuseOriginal(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	id := "123456789"
	dir := filepath.Join(home, "conf", "online", id)
	priv, pub, algo, err := keys.GenerateNodeKeys("gnb")
	if err != nil {
		t.Fatal(err)
	}
	if err = keys.WriteNodeKeys(dir, priv, pub, algo, id, strings.Repeat("01", 32)); err != nil {
		t.Fatal(err)
	}
	original := http.DefaultTransport
	defer func() { http.DefaultTransport = original }()
	calls := 0
	http.DefaultTransport = claimTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		var payload map[string]any
		if json.NewDecoder(r.Body).Decode(&payload) != nil || payload["public_key"] != pub || payload["algorithm"] != algo || payload["force"] != nil || len(payload) != 4 {
			t.Fatal("expected only original public identity and pairing fields")
		}
		if calls == 2 {
			body := `{"success":true,"data":{"node_id":"123456789","tenant_id":"12345","vpn_type":"gnb","back_pub_hex":"` + strings.Repeat("02", 32) + `"}}`
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
		}
		return &http.Response{StatusCode: 409, Body: io.NopCloser(strings.NewReader(`{"error_code":"CLAIM_KEY_EXISTS"}`)), Header: make(http.Header)}, nil
	})
	args := []string{"--token", strings.Repeat("ab", 32), "--reuse-keys"}
	if nodeClaimWithToken(args) != 2 {
		t.Fatal("missing node")
	}
	args = append(args, "--node", id)
	if nodeClaimWithToken(append(args, "--rebuild-keys")) != 2 {
		t.Fatal("conflicting flags")
	}
	if nodeClaimWithToken(args) != 3 || calls != 1 {
		t.Fatal("conflict should stop before overwrite")
	}
	path := filepath.Join(dir, "security", id)
	if nodeClaimWithToken(args) != 0 || calls != 2 {
		t.Fatal("original key binding failed")
	}
	gotPriv, gotPub, _, gotID, e := keys.LoadNodeKeys(dir)
	if e != nil || gotPriv != priv || gotPub != pub || gotID != id {
		t.Fatal("binding changed original identity")
	}
	if e := os.WriteFile(path+".public", []byte("bad"), 0600); e != nil {
		t.Fatal(e)
	}
	if nodeClaimWithToken(args) != 1 || calls != 2 {
		t.Fatal("mismatched key reached server")
	}
	if e := os.Remove(path + ".private"); e != nil {
		t.Fatal(e)
	}
	if nodeClaimWithToken(args) != 1 || calls != 2 {
		t.Fatal("missing key reached server")
	}
}
