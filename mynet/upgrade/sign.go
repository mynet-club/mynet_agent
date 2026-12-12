package upgrade

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
)

const (
	// SignaturePrefix 统一签名格式：v1:<key_id>:<base64(ed25519_sig)>
	SignaturePrefix = "v1"

	// ArtifactSignDomain 产物元数据签名域隔离前缀，防止跨用途重放
	ArtifactSignDomain = "mynet-release-artifact-v1"

	// FileSignDomain 通用文件（如 manifest.json / checksums.txt）签名域隔离前缀
	FileSignDomain = "mynet-release-file-v1"
)

// ArtifactSignMeta 参与 Ed25519 签名的产物规范元数据。
// 把 product/version/platform/arch/filename/size/sha256 全部绑定进签名，
// 防止攻击者把合法旧版或异平台包移花接木到另一个条目下。
type ArtifactSignMeta struct {
	Product  string
	Version  string
	Platform string
	Arch     string
	Filename string
	Size     int64
	SHA256   string
}

// CanonicalArtifactPayload 生成确定性、可人工审计的产物待签字节串。
func CanonicalArtifactPayload(m ArtifactSignMeta) ([]byte, error) {
	product := strings.TrimSpace(m.Product)
	version := strings.TrimSpace(m.Version)
	platform := strings.TrimSpace(m.Platform)
	arch := strings.TrimSpace(m.Arch)
	filename := strings.TrimSpace(m.Filename)
	sum := normalizeChecksum(m.SHA256)

	if product == "" || version == "" || platform == "" || arch == "" || filename == "" {
		return nil, fmt.Errorf("sign: 产物元数据缺必填字段（product/version/platform/arch/filename 均不得为空）")
	}
	if m.Size <= 0 {
		return nil, fmt.Errorf("sign: 产物 size 必须 > 0，得到 %d", m.Size)
	}
	if len(sum) != 64 {
		return nil, fmt.Errorf("sign: sha256 长度必须为 64 位十六进制，得到 %d", len(sum))
	}

	var b strings.Builder
	b.WriteString(ArtifactSignDomain)
	b.WriteByte('\n')
	b.WriteString("product=")
	b.WriteString(product)
	b.WriteByte('\n')
	b.WriteString("version=")
	b.WriteString(version)
	b.WriteByte('\n')
	b.WriteString("platform=")
	b.WriteString(platform)
	b.WriteByte('\n')
	b.WriteString("arch=")
	b.WriteString(arch)
	b.WriteByte('\n')
	b.WriteString("file=")
	b.WriteString(filename)
	b.WriteByte('\n')
	b.WriteString("size=")
	b.WriteString(strconv.FormatInt(m.Size, 10))
	b.WriteByte('\n')
	b.WriteString("sha256=")
	b.WriteString(sum)
	b.WriteByte('\n')
	return []byte(b.String()), nil
}

// KeyID 计算公钥的短标识（SHA-256 前 8 位小写十六进制），用于快速定位轮换密钥。
func KeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:4])
}

// GenerateKeyPair 生成一对新的 Ed25519 发布签名密钥。
// 私钥以 32 字节 seed 的标准 Base64 表示，公钥以 32 字节标准 Base64 表示。
func GenerateKeyPair() (pubB64, privSeedB64, keyID string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", "", fmt.Errorf("keygen: %w", err)
	}
	pubB64 = base64.StdEncoding.EncodeToString(pub)
	privSeedB64 = base64.StdEncoding.EncodeToString(priv.Seed())
	keyID = KeyID(pub)
	return pubB64, privSeedB64, keyID, nil
}

// ParsePrivateKey 解析 Base64 编码的 Ed25519 私钥（支持 32 字节 seed 或 64 字节完整私钥）。
func ParsePrivateKey(raw string) (ed25519.PrivateKey, error) {
	s := stripKeyComments(raw)
	if s == "" {
		return nil, fmt.Errorf("sign: 私钥内容为空")
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("sign: 解码私钥 base64 失败: %w", err)
	}
	switch len(b) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(b), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(b), nil
	default:
		return nil, fmt.Errorf("sign: 非法私钥长度 %d（期望 32 或 64 字节）", len(b))
	}
}

// ParsePublicKey 解析 Base64 编码的 32 字节 Ed25519 公钥。
func ParsePublicKey(raw string) (ed25519.PublicKey, error) {
	s := stripKeyComments(raw)
	if s == "" {
		return nil, fmt.Errorf("sign: 公钥内容为空")
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("sign: 解码公钥 base64 失败: %w", err)
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("sign: 非法公钥长度 %d（期望 32 字节）", len(b))
	}
	return ed25519.PublicKey(b), nil
}

// SignArtifact 对单个发布产物的规范元数据签名，返回 v1:<key_id>:<base64_sig>。
func SignArtifact(privB64 string, meta ArtifactSignMeta) (string, error) {
	payload, err := CanonicalArtifactPayload(meta)
	if err != nil {
		return "", err
	}
	return signRaw(privB64, payload)
}

// VerifyArtifactSignature 用受信任公钥集合验证产物签名。
// 任意一把受信任公钥验证通过即成功（支持主/备密钥无缝轮换）。
func VerifyArtifactSignature(sig string, meta ArtifactSignMeta, trustedPubs []string) error {
	payload, err := CanonicalArtifactPayload(meta)
	if err != nil {
		return err
	}
	return verifyRaw(sig, payload, trustedPubs)
}

// SignFileBytes 对文件内容（如 manifest.json / checksums.txt）带域前缀签名。
func SignFileBytes(privB64 string, data []byte) (string, error) {
	h := sha256.Sum256(data)
	payload := []byte(fmt.Sprintf("%s\nsize=%d\nsha256=%s\n", FileSignDomain, len(data), hex.EncodeToString(h[:])))
	return signRaw(privB64, payload)
}

// VerifyFileBytesSignature 验证文件内容签名。
func VerifyFileBytesSignature(sig string, data []byte, trustedPubs []string) error {
	h := sha256.Sum256(data)
	payload := []byte(fmt.Sprintf("%s\nsize=%d\nsha256=%s\n", FileSignDomain, len(data), hex.EncodeToString(h[:])))
	return verifyRaw(sig, payload, trustedPubs)
}

// LoadKeyFile 从文件读取密钥字符串。
func LoadKeyFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func signRaw(privB64 string, payload []byte) (string, error) {
	priv, err := ParsePrivateKey(privB64)
	if err != nil {
		return "", err
	}
	pub := priv.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(priv, payload)
	return fmt.Sprintf("%s:%s:%s", SignaturePrefix, KeyID(pub), base64.StdEncoding.EncodeToString(sig)), nil
}

func verifyRaw(sig string, payload []byte, trustedPubs []string) error {
	sig = strings.TrimSpace(sig)
	if sig == "" {
		return fmt.Errorf("verify: 签名为空")
	}
	if len(trustedPubs) == 0 {
		return fmt.Errorf("verify: 未配置任何受信任发布公钥")
	}

	parts := strings.Split(sig, ":")
	if len(parts) != 3 || parts[0] != SignaturePrefix {
		return fmt.Errorf("verify: 签名格式非法（期望 v1:<key_id>:<base64>）")
	}
	wantKeyID := parts[1]
	sigBytes, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return fmt.Errorf("verify: 解码签名 base64 失败: %w", err)
	}
	if len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("verify: 签名长度非法（期望 64 字节，得到 %d）", len(sigBytes))
	}

	matchedKey := false
	for _, rawPub := range trustedPubs {
		pub, err := ParsePublicKey(rawPub)
		if err != nil {
			continue
		}
		if KeyID(pub) != wantKeyID {
			continue
		}
		matchedKey = true
		if ed25519.Verify(pub, payload, sigBytes) {
			return nil
		}
	}

	if !matchedKey {
		return fmt.Errorf("verify: 未找到匹配 key_id=%s 的受信任公钥", wantKeyID)
	}
	return fmt.Errorf("verify: Ed25519 签名校验失败（key_id=%s，产物或元数据可能已被篡改）", wantKeyID)
}

func stripKeyComments(raw string) string {
	var lines []string
	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		lines = append(lines, t)
	}
	return strings.Join(lines, "")
}
