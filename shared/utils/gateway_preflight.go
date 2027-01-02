package utils

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coder/websocket"
)

type GatewayProof struct {
	Channel     string            `json:"channel"`
	Receipts    map[string]string `json:"-"`
	Tenant      string            `json:"origin_tenant_id"`
	Host        string            `json:"external_host"`
	Scope       string            `json:"external_host_scope"`
	Instance    string            `json:"instance_id"`
	Certificate string            `json:"certificate_id"`
	Version     int64             `json:"policy_version"`
	Challenge   string            `json:"challenge"`
	Expires     int64             `json:"expires_at"`
}

// The API checks the exact receipt against its short-lived cache before activation.
func decodeReceipt(raw string, out *GatewayProof) error {
	data, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}

// ProbeCandidate verifies HTTPS and WSS against the same mTLS identity. It never grants
// business access, changes the active gateway or marks UDP ready.
func ProbeCandidate(ctx context.Context, hc *http.Client, host, tenant string, version int64) (GatewayProof, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var proof GatewayProof
	denied := errors.New("候选网关预检失败，未切换入口")
	u, e := url.Parse("https://" + host)
	if e != nil || u.Hostname() != host || !strings.Contains(host, ".") || strings.HasSuffix(host, ".mynet.club") || tenant == "" || version < 1 {
		return proof, denied
	}
	var random [32]byte
	if _, e = rand.Read(random[:]); e != nil {
		return proof, e
	}
	nonce := hex.EncodeToString(random[:])
	req, e := http.NewRequestWithContext(ctx, "GET", "https://"+host+"/api/v1/gateway/preflight/verify?challenge="+nonce, nil)
	if e != nil {
		return proof, e
	}
	client := *hc
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, e := client.Do(req)
	if e != nil {
		return proof, denied
	}
	defer resp.Body.Close()
	var envelope struct {
		Data struct {
			Proof string `json:"proof"`
		} `json:"data"`
	}
	now := time.Now().Unix()
	if resp.StatusCode != 200 || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || json.NewDecoder(io.LimitReader(resp.Body, 16384)).Decode(&envelope) != nil ||
		decodeReceipt(envelope.Data.Proof, &proof) != nil || proof.Challenge != nonce || proof.Host != host || proof.Tenant != tenant ||
		proof.Channel != "https" || proof.Scope != "candidate_preflight" || proof.Version != version || proof.Instance == "" || proof.Certificate == "" || proof.Expires <= now || proof.Expires > now+150 {
		return GatewayProof{}, denied
	}
	if _, e = rand.Read(random[:]); e != nil {
		return GatewayProof{}, e
	}
	nonce = hex.EncodeToString(random[:])
	conn, _, e := websocket.Dial(ctx, "wss://"+host+"/v1/gateway/preflight", &websocket.DialOptions{HTTPClient: &client, Subprotocols: []string{"mynet.preflight.v1"}})
	if e != nil {
		return GatewayProof{}, denied
	}
	defer conn.CloseNow()
	conn.SetReadLimit(16384)
	ping, _ := json.Marshal(map[string]string{"t": "ping", "challenge": nonce})
	if conn.Subprotocol() != "mynet.preflight.v1" || conn.Write(ctx, websocket.MessageText, ping) != nil {
		return GatewayProof{}, denied
	}
	typ, data, e := conn.Read(ctx)
	var pong struct {
		Type  string `json:"t"`
		Proof string `json:"proof"`
	}
	var ws GatewayProof
	if e != nil || typ != websocket.MessageText || json.Unmarshal(data, &pong) != nil || pong.Type != "pong" ||
		decodeReceipt(pong.Proof, &ws) != nil || ws.Challenge != nonce || ws.Tenant != proof.Tenant ||
		ws.Host != proof.Host || ws.Instance != proof.Instance || ws.Certificate != proof.Certificate || ws.Version != proof.Version ||
		ws.Channel != "wss" || ws.Scope != proof.Scope || ws.Expires <= time.Now().Unix() || ws.Expires > now+150 {
		return GatewayProof{}, denied
	}
	if _, e = rand.Read(random[:]); e != nil {
		return GatewayProof{}, e
	}
	nonce = hex.EncodeToString(random[:])
	req, e = http.NewRequestWithContext(ctx, "GET", "https://"+host+"/console/gateway-preflight?challenge="+nonce, nil)
	if e != nil {
		return GatewayProof{}, denied
	}
	page, e := client.Do(req)
	if e != nil {
		return GatewayProof{}, denied
	}
	defer page.Body.Close()
	var console GatewayProof
	receipt := page.Header.Get("X-MyNet-Console-Proof")
	html, e := io.ReadAll(io.LimitReader(page.Body, 1<<20))
	if e != nil || page.StatusCode != 200 || !strings.Contains(strings.ToLower(string(html)), "<html") && !strings.Contains(strings.ToLower(string(html)), "<!doctype html") ||
		decodeReceipt(receipt, &console) != nil || console.Channel != "console" || console.Challenge != nonce || console.Host != host || console.Tenant != tenant || console.Scope != proof.Scope || console.Version != version || console.Certificate != proof.Certificate || console.Instance != proof.Instance || console.Expires <= time.Now().Unix() || console.Expires > now+150 {
		return GatewayProof{}, denied
	}
	proof.Receipts = map[string]string{"https": envelope.Data.Proof, "wss": pong.Proof, "console": receipt}
	return proof, nil
}
