package localapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"time"
)

var errRemote = errors.New("远程会话不可用或授权已失效")

type remoteGrant struct {
	Source    string `json:"source"`
	Target    string `json:"target"`
	SourceIP  string `json:"source_ip"`
	TargetIP  string `json:"target_ip"`
	ClientPin string `json:"client_pin"`
	ServerPin string `json:"server_pin"`
	Expires   int64  `json:"expires"`
	Upgrade   bool   `json:"upgrade"`
}

// Keep VIP socket selection separate from certificate and session policy.
type remoteLink struct {
	listen func(string, string) (net.Listener, error)
	dial   func(context.Context, string, string, string) (net.Conn, error)
}

func dialRemoteVIP(ctx context.Context, source, network, address string) (net.Conn, error) {
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}, Timeout: 5 * time.Second}
	return d.DialContext(ctx, network, address)
}

type remoteNode struct {
	link             remoteLink
	api              *Server
	id               string
	current, allowed func() bool
	exchange         func(context.Context, []byte) ([]byte, error)
	mu               sync.Mutex
	inbound          *remoteListener
	outbound         *remoteClient
}

type remoteClient struct {
	session, handle string
	cert            tls.Certificate
	grant           remoteGrant
}

type remoteListener struct {
	node    *remoteNode
	session string
	grant   remoteGrant
	server  *http.Server
}

func (s *Server) AttachRemoteMCP(ctx context.Context, id string, current, allowed func() bool, exchange func(context.Context, []byte) ([]byte, error)) func(context.Context, string, string) error {
	revision := s.BindingRevision()
	n := &remoteNode{api: s, id: id, allowed: allowed, exchange: exchange, link: remoteLink{listen: net.Listen, dial: dialRemoteVIP}}
	n.current = func() bool {
		return ctx.Err() == nil && current() && s.remoteMCP.Load() == n && s.BindingRevision() == revision
	}
	if old := s.remoteMCP.Swap(n); old != nil {
		old.stop("")
	}
	context.AfterFunc(ctx, func() { s.remoteMCP.CompareAndSwap(n, nil); n.stop("") })
	return n.command
}

func validRemoteID(id string) bool {
	if len(id) != 64 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

func (n *remoteNode) auth(ctx context.Context, session, action string, fields map[string]string) (remoteGrant, error) {
	var g remoteGrant
	if !validRemoteID(session) || !n.current() {
		return g, errRemote
	}
	if fields == nil {
		fields = map[string]string{}
	}
	fields["session"], fields["action"] = session, action
	raw, _ := json.Marshal(fields)
	b, err := n.exchange(ctx, raw)
	if err != nil || !n.current() || ctx.Err() != nil {
		return g, errRemote
	}
	if action == "receipt" {
		return g, nil
	}
	if json.Unmarshal(b, &g) != nil || !g.valid() {
		return g, errRemote
	}
	return g, nil
}

func (g remoteGrant) valid() bool {
	left := g.Expires - time.Now().Unix()
	return left > 0 && left <= 4*3600+60 && g.Source != "" && g.Target != "" && g.Source != g.Target &&
		g.SourceIP != g.TargetIP && net.ParseIP(g.TargetIP).To4().IsPrivate() && net.ParseIP(g.SourceIP).To4().IsPrivate() && validRemoteID(g.ClientPin)
}

func remoteCertificate() (tls.Certificate, string, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(5 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	pin := sha256.Sum256(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, hex.EncodeToString(pin[:]), err
}

// Each side pins the other end's full ephemeral certificate obtained through the
// node-authenticated management channel. Neither a public CA nor the VIP is an identity.
func remoteTLS(cert tls.Certificate, pin string, server bool) *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true}
	if server {
		cfg.ClientAuth = tls.RequireAnyClientCert
	} else {
		cfg.InsecureSkipVerify = true
	} // verified below by exact certificate pin
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) != 1 {
			return errRemote
		}
		sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
		if hex.EncodeToString(sum[:]) != pin {
			return errRemote
		}
		return nil
	}
	return cfg
}

func (n *remoteNode) stop(session string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if session == "" {
		n.outbound = nil
	}
	if l := n.inbound; l != nil && (session == "" || session == l.session) {
		n.inbound = nil
		_ = l.server.Close()
	}
}

func (n *remoteNode) command(ctx context.Context, command, session string) error {
	if !validRemoteID(session) {
		return errRemote
	}
	if command == "mynet.mcp.disable" {
		n.stop(session)
		return nil
	}
	if !n.allowed() || !n.current() {
		return errRemote
	}
	if command == "mynet.mcp.receipt" {
		return n.reportUpgrade(ctx, session)
	}
	if command != "mynet.mcp.enable" {
		return errRemote
	}
	g, err := n.auth(ctx, session, "claim", nil)
	if err != nil || g.Target != n.id {
		return errRemote
	}
	cert, pin, err := remoteCertificate()
	if err != nil {
		return err
	}
	ln, err := n.link.listen("tcp4", net.JoinHostPort(g.TargetIP, "8096"))
	if err != nil {
		return err
	}
	g.ServerPin = pin
	l := &remoteListener{node: n, session: session, grant: g}
	l.server = &http.Server{Handler: l, ReadTimeout: 10 * time.Second, WriteTimeout: 65 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192}
	n.mu.Lock()
	if n.inbound != nil || !n.current() || !n.allowed() {
		n.mu.Unlock()
		ln.Close()
		return errRemote
	}
	n.inbound = l
	n.mu.Unlock()
	go func() { _ = l.server.Serve(tls.NewListener(ln, remoteTLS(cert, g.ClientPin, true))); n.stop(session) }()
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for range ticker.C {
			n.mu.Lock()
			active := n.inbound == l
			n.mu.Unlock()
			if !active {
				return
			}
			if !g.valid() || !n.current() || !n.allowed() {
				n.stop(session)
				return
			}
		}
	}()
	ready, err := n.auth(ctx, session, "ready", map[string]string{"pin": pin})
	if err != nil || ready != g {
		n.stop(session)
		return errRemote
	}
	return nil
}

// The loopback bridge accepts no URL or credentials from the model. Only the
// browser that created this in-memory handle can use the client certificate.
func (s *Server) remoteBridge(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	cookie, err := r.Cookie(AuthCookieName)
	n := s.remoteMCP.Load()
	if r.Method != "POST" || !net.ParseIP(host).IsLoopback() || r.Header.Get("Origin") != "http://"+r.Host || err != nil || cookie.Value == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(s.Token())) != 1 || n == nil || !n.current() {
		http.Error(w, "本机管理会话不可用", 403)
		return
	}
	var in struct {
		Action, Session, Handle, Target string
		RPC                             json.RawMessage
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&in) != nil || !validRemoteID(in.Session) {
		http.Error(w, "无效请求", 400)
		return
	}
	ctx := r.Context()
	if in.Action == "bind" {
		cert, pin, e := remoteCertificate()
		if e != nil {
			http.Error(w, "证书创建失败", 500)
			return
		}
		g, e := n.auth(ctx, in.Session, "bind", map[string]string{"pin": pin})
		if e != nil || g.Source != n.id || g.Target != in.Target || g.ClientPin != pin {
			http.Error(w, "授权失败", 403)
			return
		}
		c := &remoteClient{in.Session, newToken(), cert, g}
		n.mu.Lock()
		n.outbound = c
		n.mu.Unlock()
		session := c.session
		time.AfterFunc(time.Until(time.Unix(g.Expires, 0)), func() {
			n.mu.Lock()
			if n.outbound != nil && n.outbound.session == session {
				n.outbound = nil
			}
			n.mu.Unlock()
		})
		writeJSON(w, 200, map[string]string{"handle": c.handle})
		return
	}
	n.mu.Lock()
	c := n.outbound
	if c == nil || c.session != in.Session || c.handle != in.Handle || c.grant.Target != in.Target || !c.grant.valid() {
		n.mu.Unlock()
		http.Error(w, "会话已结束", 403)
		return
	}
	if in.Action == "drop" {
		n.outbound = nil
		n.mu.Unlock()
		writeJSON(w, 200, map[string]bool{"closed": true})
		return
	}
	n.mu.Unlock()
	if in.Action != "rpc" || len(in.RPC) == 0 {
		http.Error(w, "无效操作", 400)
		return
	}
	g, e := n.auth(ctx, c.session, "check", nil)
	expected := c.grant
	expected.ServerPin = g.ServerPin
	if e != nil || g != expected {
		http.Error(w, "远端授权失效", 403)
		return
	}
	if !validRemoteID(g.ServerPin) {
		writeJSON(w, 200, map[string]bool{"pending": true})
		return
	}
	data, e := c.call(ctx, n.link, g, in.RPC)
	n.mu.Lock()
	active := n.outbound == c
	n.mu.Unlock()
	if e != nil || !n.current() || !active || !g.valid() {
		http.Error(w, "远端 MCP 无法连接", 502)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(data)
}

func (c *remoteClient) call(ctx context.Context, link remoteLink, g remoteGrant, raw []byte) ([]byte, error) {
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		return link.dial(ctx, g.SourceIP, network, address)
	}
	transport := &http.Transport{TLSClientConfig: remoteTLS(c.cert, g.ServerPin, false), DialContext: dial, DisableKeepAlives: true, TLSHandshakeTimeout: 5 * time.Second}
	client := http.Client{Transport: transport, Timeout: 65 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+net.JoinHostPort(g.TargetIP, "8096")+"/mcp", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, errRemote
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, mcpMaxBodyBytes))
	if !json.Valid(b) {
		return nil, errRemote
	}
	return b, err
}
