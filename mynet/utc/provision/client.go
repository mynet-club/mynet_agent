// Package provision orchestrates UTC through an authenticated Agent relay.
// Hosts own storage and process lifetime. Only the server grants a policy.
package provision

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/utc/enrollment"
)

type Client struct {
	Context context.Context // optional host lifetime, including retry backoff
	Node    string
	Current func() bool
	Call    func(method, path string, body any) ([]byte, int, error)
}

type Topology struct {
	Transport string   `json:"transport_id"`
	Node      string   `json:"node_id"`
	Edges     []string `json:"edge_candidates"`
	Pins      []string `json:"edge_candidate_pins"`
	Peers     []Peer   `json:"peers"`
}

type Peer struct {
	RemoteEnabled bool   `json:"remote_enabled,omitempty"`
	Name          string `json:"name"`
	ID            uint64 `json:"transport_id"`
}
type Effective struct {
	ID      string `json:"transport_id"`
	Enabled bool   `json:"effective_enabled"`
}

var errUTCPending = errors.New("云端节点尚未就绪，请稍后重试")

// Wait for a freshly issued certificate to become valid on this device.
// Never advance the verification clock or retry the enrollment request.
func waitForValidity(ctx context.Context, start time.Time) error {
	delay := time.Until(start)
	if delay <= 0 {
		return nil
	}
	if delay > 3*time.Second {
		return errors.New("节点证书尚未生效，请核对本机与签发服务时间")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func verifyCA(ctx context.Context, bundle enrollment.UTCEnrollInstallRequest) error {
	block, _ := pem.Decode([]byte(bundle.CertificatePEM))
	roots := x509.NewCertPool()
	if block != nil && roots.AppendCertsFromPEM([]byte(bundle.CAPEM)) {
		cert, err := x509.ParseCertificate(block.Bytes)
		if err == nil {
			if err := waitForValidity(ctx, cert.NotBefore); err != nil {
				return err
			}
			_, err = cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
			if err == nil {
				return nil
			}
		}
	}
	return errors.New("节点证书信任链不完整，请检查云端 UTC 签发配置")
}

var ErrAccount = errors.New("请登录当前在线节点所属的帐号")

func validID(node string) bool {
	id, err := strconv.ParseUint(node, 10, 64)
	return err == nil && id > 0 && strconv.FormatUint(id, 10) == node
}

func (m Client) current() bool {
	return (m.Context == nil || m.Context.Err() == nil) && m.Current != nil && m.Current()
}

type responseError struct {
	status int
	cause  error
}

func (e *responseError) Error() string { return e.cause.Error() }
func (e *responseError) Unwrap() error { return e.cause }
func (e *responseError) rejected() bool {
	return e.status == 400 || e.status == 403 || e.status == 409 || e.status == 422
}

var errPeerNotRegistered = errors.New("对端尚未注册 UTC，请先在对端开启 UTC 后重试")

func (m Client) request(method, path string, body, out any) (result error) {
	if m.Context != nil && m.Context.Err() != nil {
		return m.Context.Err()
	}
	if !m.current() || m.Call == nil || !validID(m.Node) {
		return ErrAccount
	}
	raw, code, err := m.Call(method, "/api/v1/utc/"+path, body)
	if m.Context != nil && m.Context.Err() != nil {
		return m.Context.Err()
	}
	if !m.current() {
		return ErrAccount
	}
	var env struct {
		Success   bool            `json:"success"`
		Data      json.RawMessage `json:"data"`
		ErrorCode string          `json:"error_code"`
	}
	if json.Unmarshal(raw, &env) != nil || err != nil || code < 200 || code >= 300 || !env.Success {
		if code == 400 || code == 403 || code == 409 || code == 422 {
			defer func() { result = &responseError{code, result} }()
		}
		if code == 401 {
			return ErrAccount
		}
		switch env.ErrorCode {
		case "UTC_PEER_NOT_REGISTERED":
			return errPeerNotRegistered
		case "UTC_POLICY_REQUIRED":
			return errors.New("当前网络区未配置 UTC 默认额度")
		case "UTC_POLICY_BLOCKED", "UTC_NOT_ENABLED":
			return errors.New("请检查两端的 UTC 权限、开关与可用额度")
		case "UTC_SYNC_PENDING", "UTC_CORE_UNAVAILABLE":
			return errUTCPending
		}
		if code == 503 && path == "pair-requests" {
			return errors.New("云端节点尚未就绪，请稍后重试")
		}
		if code == 409 {
			return errors.New("UTC 身份或配对冲突，请核对原节点身份")
		}
		return fmt.Errorf("UTC 服务请求失败（HTTP %d）", code)
	}
	if out != nil && json.Unmarshal(env.Data, out) != nil {
		return errors.New("UTC 响应格式不匹配")
	}
	return nil
}

func (m Client) Acceleration() ([]Effective, error) {
	var a struct{ Items []Effective }
	err := m.request("GET", "acceleration", nil, &a)
	return a.Items, err
}

// Identity is supplied by the local host. An existing installation is reused.
type Identity interface {
	Ready() (bool, error)
	CSR() (string, error)
	Install(enrollment.UTCEnrollInstallRequest) error
}

// EnsureIdentity installs only the local identity. It never changes switches or pairs.
func (m Client) EnsureIdentity(host Identity) error {
	ready, e := host.Ready()
	if e != nil || ready {
		return e
	}
	csr, e := host.CSR()
	if e != nil {
		return errors.New("本机 UTC 身份初始化失败")
	}
	var bundle struct {
		enrollment.UTCEnrollInstallRequest
		Transport string `json:"transport_id"`
		Node      string `json:"node_id"`
	}
	if e = m.request("POST", "client-enroll", map[string]string{"node_id": m.Node, "csr_pem": csr}, &bundle); e != nil {
		return fmt.Errorf("注册身份：%w", e)
	}
	if !m.current() || bundle.Transport != m.Node || bundle.Node != m.Node {
		return ErrAccount
	}
	if e = verifyCA(m.Context, bundle.UTCEnrollInstallRequest); e != nil {
		return e
	}

	if !m.current() {
		return ErrAccount
	}
	if e = host.Install(bundle.UTCEnrollInstallRequest); e != nil {
		return errors.New("UTC 证书或信任材料校验失败")
	}
	return nil
}

func (m Client) SetEnabled(on bool) error {
	var err error
	var effective Effective
	if err = m.request("PUT", "acceleration/"+m.Node, map[string]bool{"enabled": on}, &effective); err != nil {
		return fmt.Errorf("加速开关：%w", err)
	}
	if !m.current() || effective.ID != m.Node {
		return ErrAccount
	}
	if effective.Enabled != on {
		return errors.New("云端未批准当前加速状态，请检查帐号权限与额度")
	}

	return nil
}

func (m Client) Open(host Identity, peer string) (Topology, error) {
	var e error
	if !validID(m.Node) || !validID(peer) || peer == m.Node || host == nil {
		return Topology{}, errors.New("请选择另一个在线节点")
	}
	if !m.current() {
		return Topology{}, ErrAccount
	}
	if e = m.EnsureIdentity(host); e != nil {
		return Topology{}, e
	}
	if e = m.enableAndPair(peer); e != nil {
		return Topology{}, e
	}
	return m.Config()
}

// The API requires both endpoints to be effective. Only the local switch
// belongs to this session. A rejected pairing must not change the peer.
func (m Client) enableAndPair(peer string) error {
	if err := m.SetEnabled(true); err != nil {
		return err
	}
	return m.pair(peer)
}

func (m Client) Config() (Topology, error) {
	var err error
	var cfg Topology
	if err = m.request("GET", "client-config?node_id="+m.Node, nil, &cfg); err != nil {
		return cfg, fmt.Errorf("同步拓扑：%w", err)
	}
	if cfg.Node != m.Node || cfg.Transport != m.Node || !m.current() {
		return cfg, ErrAccount
	}

	return cfg, nil
}

func (m Client) pair(peer string) error {
	body := map[string]any{"transport_id": m.Node, "peer_transport_id": peer, "reason": "MyNet UTC 加速", "provision": true}
	var result struct {
		Provisioned bool `json:"provisioned"`
	}
	for attempt := 0; ; attempt++ {
		err := m.request("POST", "pair-requests", body, &result)
		if errors.Is(err, errUTCPending) && attempt < 3 {
			ctx := m.Context
			if ctx == nil {
				ctx = context.Background()
			}
			timer := time.NewTimer(time.Second << attempt)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("配对：%w", err)
		}
		if !result.Provisioned {
			return errors.New("云端未确认 UTC 开通，请检查服务版本")
		}
		return nil
	}
}
