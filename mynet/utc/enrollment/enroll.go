package enrollment

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mynet-club/mynet_agent/mynet/utc/endpoint"
)

// UTCEnrollTrust carries the UTC Core public trust fields returned by cloud enroll.
type UTCEnrollTrust struct {
	CorePublicKey string `json:"core_public_key"`
}

// UTCEnrollMaterial carries the UTC material service endpoint and pins returned by cloud enroll.
type UTCEnrollMaterial struct {
	URL              string `json:"url"`
	ServerPin        string `json:"server_pin"`
	EdgePin          string `json:"edge_pin"`
	CoreTicketPublic string `json:"core_ticket_public"`
	Issuer           string `json:"issuer"`
	KeyID            string `json:"key_id"`
	RelayPin         string `json:"relay_pin"`
	RelayPublic      string `json:"relay_public"`
}

// UTCEnrollInstallRequest is the JSON payload accepted by POST /api/v1/utc/enroll/install.
type UTCEnrollInstallRequest struct {
	CertificatePEM string            `json:"certificate_pem"`
	CAPEM          string            `json:"ca_pem"`
	Trust          UTCEnrollTrust    `json:"trust"`
	Material       UTCEnrollMaterial `json:"material"`
}

func utcFileExists(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

func WriteFileAtomicPerm(path string, content []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func loadOrCreateClientKey(keyPath string) (*ecdsa.PrivateKey, error) {
	if utcFileExists(keyPath) {
		raw, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, fmt.Errorf("读取本机 UTC 私钥失败: %w", err)
		}
		block, _ := pem.Decode(raw)
		if block != nil {
			if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
				if ec, ok := k.(*ecdsa.PrivateKey); ok {
					return ec, nil
				}
			}
			if ec, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				return ec, nil
			}
		}
		return nil, errors.New("已有 UTC 身份文件无效，请恢复原身份后重试")
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("生成本机 UTC 私钥失败: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("编码本机 UTC 私钥失败: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := WriteFileAtomicPerm(keyPath, pemBytes, 0o600); err != nil {
		return nil, fmt.Errorf("写入本机 UTC 私钥失败: %w", err)
	}
	return priv, nil
}

// GenerateEnrollCSR generates (or reuses) a local ECDSA P-256 private key at
// dir/client.key (0600) and returns a PKCS#10 CSR PEM.
// The private key never leaves the local machine.
func GenerateEnrollCSR(dir, nodeID string) (string, error) {

	keyPath := filepath.Join(dir, "client.key")
	priv, err := loadOrCreateClientKey(keyPath)
	if err != nil {
		return "", err
	}
	cn := "utc-node"
	if s := strings.TrimSpace(nodeID); s != "" {
		cn = "utc-node-" + s
	}
	tmpl := &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cn},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, tmpl, priv)
	if err != nil {
		return "", fmt.Errorf("生成 UTC CSR 失败: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE REQUEST",
		Bytes: csrDER,
	})), nil
}

func validateHex64(name, val string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(val))
	if len(s) != 64 {
		return "", fmt.Errorf("%s 必须是 64 位十六进制", name)
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", fmt.Errorf("%s 必须是合法十六进制", name)
	}
	return s, nil
}

// InstallEnrollBundle validates and atomically installs the signed client cert,
// CA cert, identity.ref, trust.ref, material.ref, and utcd.refs with strict
// utcd v3 file permissions (0600 for private/ref files, 0644 for certs, 0700 for state_dir).
func InstallEnrollBundle(refsPath, stateDir string, req UTCEnrollInstallRequest) error {

	dir := filepath.Dir(refsPath)
	keyPath := filepath.Join(dir, "client.key")
	if !utcFileExists(keyPath) {
		return errors.New("缺少本机 UTC 私钥 client.key，请先生成 CSR")
	}

	certBlock, _ := pem.Decode([]byte(req.CertificatePEM))
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return errors.New("certificate_pem 不是有效的 PEM 证书")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return fmt.Errorf("解析客户端证书失败: %w", err)
	}

	key, err := loadOrCreateClientKey(keyPath)
	if err != nil {
		return err
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return errors.New("客户端证书与本机 UTC 身份不匹配")
	}

	caBlock, _ := pem.Decode([]byte(req.CAPEM))
	if caBlock == nil || caBlock.Type != "CERTIFICATE" {
		return errors.New("ca_pem 不是有效的 PEM 证书")
	}
	if _, err := x509.ParseCertificate(caBlock.Bytes); err != nil {
		return fmt.Errorf("解析 CA 证书失败: %w", err)
	}

	corePub, err := validateHex64("trust.core_public_key", req.Trust.CorePublicKey)
	if err != nil {
		return err
	}
	serverPin, err := validateHex64("material.server_pin", req.Material.ServerPin)
	if err != nil {
		return err
	}
	edgePin, err := validateHex64("material.edge_pin", req.Material.EdgePin)
	if err != nil {
		return err
	}
	ticketPub, err := validateHex64("material.core_ticket_public", req.Material.CoreTicketPublic)
	if err != nil {
		return err
	}
	relayPin, err := validateHex64("material.relay_pin", req.Material.RelayPin)
	if err != nil {
		return err
	}
	relayPub, err := validateHex64("material.relay_public", req.Material.RelayPublic)
	if err != nil {
		return err
	}

	matURL := strings.TrimSpace(req.Material.URL)
	issuer := strings.TrimSpace(req.Material.Issuer)
	keyID := strings.TrimSpace(req.Material.KeyID)
	if matURL == "" || !strings.Contains(matURL, ":") {
		return errors.New("material.url 必须为 host:port")
	}
	if issuer == "" || keyID == "" {
		return errors.New("material.issuer 与 material.key_id 不能为空")
	}

	// A single rename of utcd.refs publishes the complete generation.
	// Keep older generations intact: a running utcd.conf can still name them.
	dir, err = os.MkdirTemp(dir, "bundle-")
	if err != nil {
		return err
	}
	published := false
	defer func() {
		if !published {
			_ = os.RemoveAll(dir)
		}
	}()
	certPath := filepath.Join(dir, "client.pem")
	caPath := filepath.Join(dir, "ca.pem")
	identityPath := filepath.Join(dir, "identity.ref")
	trustPath := filepath.Join(dir, "trust.ref")
	materialPath := filepath.Join(dir, "material.ref")

	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return fmt.Errorf("创建 UTC 状态目录失败: %w", err)
	}
	if err := WriteFileAtomicPerm(certPath, []byte(strings.TrimSpace(req.CertificatePEM)+"\n"), 0o644); err != nil {
		return fmt.Errorf("写入客户端证书失败: %w", err)
	}
	if err := WriteFileAtomicPerm(caPath, []byte(strings.TrimSpace(req.CAPEM)+"\n"), 0o644); err != nil {
		return fmt.Errorf("写入 CA 证书失败: %w", err)
	}

	identityContent := fmt.Sprintf("certificate=%s\nprivate_key=%s\n", certPath, keyPath)
	if err := WriteFileAtomicPerm(identityPath, []byte(identityContent), 0o600); err != nil {
		return fmt.Errorf("写入 identity.ref 失败: %w", err)
	}

	trustContent := fmt.Sprintf("core_public_key=%s\nca=%s\n", corePub, caPath)
	if err := WriteFileAtomicPerm(trustPath, []byte(trustContent), 0o600); err != nil {
		return fmt.Errorf("写入 trust.ref 失败: %w", err)
	}

	materialContent := fmt.Sprintf(
		"url=%s\nca=%s\ncertificate=%s\nprivate_key=%s\nserver_pin=%s\nedge_pin=%s\ncore_ticket_public=%s\nissuer=%s\nkey_id=%s\nrelay_pin=%s\nrelay_public=%s\n",
		matURL, caPath, certPath, keyPath, serverPin, edgePin, ticketPub, issuer, keyID, relayPin, relayPub,
	)
	if err := WriteFileAtomicPerm(materialPath, []byte(materialContent), 0o600); err != nil {
		return fmt.Errorf("写入 material.ref 失败: %w", err)
	}

	refsContent := fmt.Sprintf("identity_ref=%s\ntrust_ref=%s\nmaterial_ref=%s\nstate_dir=%s\n",
		identityPath, trustPath, materialPath, stateDir)
	candidate := filepath.Join(dir, "utcd.refs")
	if err := WriteFileAtomicPerm(candidate, []byte(refsContent), 0o600); err != nil {
		return fmt.Errorf("写入 utcd.refs 失败: %w", err)
	}

	if _, err := endpoint.LoadRefs(candidate); err != nil {
		return fmt.Errorf("校验 utcd.refs 失败: %w", err)
	}

	if err := os.Rename(candidate, refsPath); err != nil {
		return fmt.Errorf("发布 utcd.refs 失败: %w", err)
	}
	published = true
	return nil
}

// FileIdentity adapts the standard per-node store to provision.Identity.
// The host must validate the state directory before opening this adapter.
type FileIdentity struct{ StateDir, Node string }

func (h FileIdentity) Ready() (bool, error) {
	path := filepath.Join(h.StateDir, "utcd.refs")
	refs, err := endpoint.LoadRefs(path)
	if err == nil && refs.StateDir == h.StateDir {
		return true, nil
	}
	if _, e := os.Lstat(path); os.IsNotExist(e) {
		return false, nil
	}
	return false, errors.New("本机 UTC 引用不匹配")
}
func (h FileIdentity) CSR() (string, error) {
	return GenerateEnrollCSR(h.StateDir, h.Node)
}
func (h FileIdentity) Install(req UTCEnrollInstallRequest) error {
	return InstallEnrollBundle(filepath.Join(h.StateDir, "utcd.refs"), h.StateDir, req)
}
