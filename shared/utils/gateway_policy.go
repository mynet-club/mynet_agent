package utils

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const PolicyHeader = "X-MyNet-Gateway-Policy"

var policyMu sync.Mutex
var errPolicy = errors.New("网关签名清单无效或已过期，请检查本地信任公钥并重新发现客户域名")

type endpointPolicy struct {
	Tenant  string   `json:"tenant_id"`
	Hosts   []string `json:"hosts"`
	Version int64    `json:"policy_version"`
	Expires int64    `json:"expires_at"`
}

func policyPath() string { return filepath.Join(confDir(), "gateway-policy.json") }
func verifyClaims(raw, purpose string, out any) error {
	body, sig, _ := strings.Cut(raw, ".")
	data, e1 := base64.RawURLEncoding.Strict().DecodeString(body)
	signature, e2 := base64.RawURLEncoding.Strict().DecodeString(sig)
	pub, e3 := os.ReadFile(filepath.Join(confDir(), "gateway-policy.pub"))
	if e1 != nil || e2 != nil || e3 != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, []byte(purpose+"."+body), signature) || json.Unmarshal(data, out) != nil {
		return errPolicy
	}
	return nil
}
func verifyPolicy(raw string) (p endpointPolicy, err error) {
	if verifyClaims(raw, "mynet.gateway.v1", &p) != nil || p.Tenant == "" || len(p.Hosts) == 0 || p.Version < 1 || p.Expires <= 0 {
		return p, errPolicy
	}
	for _, host := range p.Hosts {
		u, e := url.Parse("https://" + host)
		if e != nil || u.Hostname() != host || !strings.Contains(host, ".") || strings.HasSuffix(host, ".mynet.club") {
			return p, errPolicy
		}
	}
	return p, nil
}

func readPolicy() (endpointPolicy, error) {
	b, e := os.ReadFile(policyPath())
	if os.IsNotExist(e) {
		return endpointPolicy{}, nil
	}
	if e != nil {
		return endpointPolicy{}, errPolicy
	}
	return verifyPolicy(string(b))
}

// LockedGateway keeps expired policies pinned. Only discovery may refresh them.
func LockedGateway() (string, error) {
	p, e := readPolicy()
	if e != nil || p.Tenant == "" {
		return "", e
	}
	ws := "wss://" + p.Hosts[0] + "/v1/node/connect"
	if p.Expires <= time.Now().Unix() {
		return ws, errPolicy
	}
	return ws, nil
}

func PinGatewayPolicy(raw, host string) error {
	return storeGatewayPolicy(raw, host, false)
}

// Explicit imports and a confirmed activation may move within the same tenant,
// but a passive response from a gateway cannot change the pinned hostname.
func ImportGatewayPolicy(raw, host string) error { return storeGatewayPolicy(raw, host, true) }

func storeGatewayPolicy(raw, host string, allowMove bool) error {
	policyMu.Lock()
	defer policyMu.Unlock()
	p, e := verifyPolicy(raw)
	if e != nil || p.Expires <= time.Now().Unix() || p.Hosts[0] != host {
		return errPolicy
	}
	old, e := readPolicy()
	if e != nil {
		return e
	}
	if old.Tenant != "" {
		if old.Tenant != p.Tenant || p.Version < old.Version || old.Hosts[0] != host && (!allowMove || p.Version <= old.Version) {
			return errPolicy
		}
		if old.Version == p.Version && old.Expires > time.Now().Unix() && old.Expires >= p.Expires-300 {
			return nil
		}
	}
	f, e := os.CreateTemp(ConfDir(), ".policy-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.WriteString(raw)
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), policyPath())
}

// GatewayDo checks even cached base URLs and never relays an upstream redirect.
func GatewayDo(hc *http.Client, req *http.Request) (*http.Response, error) {
	locked, e := LockedGateway()
	discovery := req.Method == "GET" && strings.SplitN(req.URL.Query().Get("path"), "?", 2)[0] == "/api/v1/system/zone-context" && req.Header.Get("Authorization") == "" && req.Header.Get("X-Node-Signature") == ""
	if e != nil && (locked == "" || !discovery) {
		return nil, e
	}
	if locked != "" && (req.URL.Scheme != "https" || "wss://"+req.URL.Host+"/v1/node/connect" != locked) {
		return nil, errPolicy
	}
	client := *hc
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req.Header.Set("X-MyNet-Policy-Client", "1")
	resp, e := client.Do(req)
	if e != nil {
		return nil, e
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.StatusCode != 304 {
		resp.Body.Close()
		return nil, errors.New("拒绝网关重定向")
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if req.Method == "POST" && req.URL.Query().Get("path") == "/api/v1/user/tenants/current/gateway/binding/activate" {
			raw := resp.Header.Get("X-MyNet-Activated-Policy")
			policy, err := verifyPolicy(raw)
			if req.URL.Scheme != "https" || err != nil || ImportGatewayPolicy(raw, policy.Hosts[0]) != nil {
				resp.Body.Close()
				return nil, errPolicy
			}
			return resp, nil
		}
		raw := resp.Header.Get(PolicyHeader)
		if raw != "" || locked != "" {
			if req.URL.Scheme != "https" || PinGatewayPolicy(raw, req.URL.Host) != nil {
				resp.Body.Close()
				return nil, errPolicy
			}
		}
	}
	return resp, nil
}
