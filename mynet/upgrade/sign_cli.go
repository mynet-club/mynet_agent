package upgrade

import (
	"crypto/ed25519"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// RunSignCLI 执行 mynet-sign 命令行工具入口，返回进程退出码。
func RunSignCLI(args []string) int {
	if len(args) < 1 {
		signUsage()
		return 2
	}
	var err error
	switch args[0] {
	case "keygen":
		err = cliKeygen(args[1:])
	case "pubkey":
		err = cliPubkey(args[1:])
	case "sign-artifact":
		err = cliSignArtifact(args[1:])
	case "verify-artifact":
		err = cliVerifyArtifact(args[1:])
	case "sign-file":
		err = cliSignFile(args[1:])
	case "verify-file":
		err = cliVerifyFile(args[1:])
	case "-h", "--help", "help":
		signUsage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "✗ 未知子命令: %s\n", args[0])
		signUsage()
		return 2
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "✗ %v\n", err)
		return 1
	}
	return 0
}

func signUsage() {
	fmt.Fprintln(os.Stderr, `用法:
  mynet-sign keygen          --out-dir <dir> [--force]
  mynet-sign pubkey          --key <keyfile>
  mynet-sign sign-artifact   --key <keyfile> --product <p> --version <v> --platform <os> --arch <a> --file <path>
  mynet-sign verify-artifact --pub <pub_or_file|@embedded> --sig <v1:...> --product <p> --version <v> --platform <os> --arch <a> --file <path>
  mynet-sign sign-file       --key <keyfile> --file <path>
  mynet-sign verify-file     --pub <pub_or_file> --sig <v1:...> --file <path>`)
}

func cliKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	outDir := fs.String("out-dir", "", "输出目录（生成 ed25519.key 与 ed25519.pub）")
	force := fs.Bool("force", false, "覆盖已有密钥文件")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *outDir == "" {
		return fmt.Errorf("需要 --out-dir")
	}
	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		return fmt.Errorf("创建目录失败: %w", err)
	}
	keyPath := filepath.Join(*outDir, "ed25519.key")
	pubPath := filepath.Join(*outDir, "ed25519.pub")
	if !*force {
		if _, err := os.Stat(keyPath); err == nil {
			return fmt.Errorf("密钥已存在: %s（拒绝覆盖，如需强制覆盖请加 --force）", keyPath)
		}
	}
	pubB64, seedB64, keyID, err := GenerateKeyPair()
	if err != nil {
		return err
	}
	keyContent := fmt.Sprintf("# MyNet Release Ed25519 Seed (key_id=%s)\n%s\n", keyID, seedB64)
	pubContent := fmt.Sprintf("# MyNet Release Ed25519 PubKey (key_id=%s)\n%s\n", keyID, pubB64)
	if err := os.WriteFile(keyPath, []byte(keyContent), 0o600); err != nil {
		return fmt.Errorf("写密钥文件失败: %w", err)
	}
	if err := os.WriteFile(pubPath, []byte(pubContent), 0o644); err != nil {
		return fmt.Errorf("写公钥文件失败: %w", err)
	}
	fmt.Printf("key_id=%s\npublic_key=%s\nkey_file=%s\npub_file=%s\n", keyID, pubB64, keyPath, pubPath)
	return nil
}

func cliPubkey(args []string) error {
	fs := flag.NewFlagSet("pubkey", flag.ContinueOnError)
	keyPath := fs.String("key", "", "密钥路径")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" {
		return fmt.Errorf("需要 --key")
	}
	raw, err := LoadKeyFile(*keyPath)
	if err != nil {
		return err
	}
	priv, err := ParsePrivateKey(raw)
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	fmt.Printf("key_id=%s\npublic_key=%s\n", KeyID(pub), base64.StdEncoding.EncodeToString(pub))
	return nil
}

func cliSignArtifact(args []string) error {
	fs := flag.NewFlagSet("sign-artifact", flag.ContinueOnError)
	keyPath := fs.String("key", "", "密钥路径")
	product := fs.String("product", "", "产品名")
	version := fs.String("version", "", "版本号")
	platform := fs.String("platform", "", "平台")
	arch := fs.String("arch", "", "架构")
	filePath := fs.String("file", "", "产物文件路径")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" || *filePath == "" {
		return fmt.Errorf("需要 --key 与 --file")
	}
	rawKey, err := LoadKeyFile(*keyPath)
	if err != nil {
		return err
	}
	meta, err := buildSignMetaFromFile(*product, *version, *platform, *arch, *filePath)
	if err != nil {
		return err
	}
	sig, err := SignArtifact(rawKey, meta)
	if err != nil {
		return err
	}
	fmt.Println(sig)
	return nil
}

func cliVerifyArtifact(args []string) error {
	fs := flag.NewFlagSet("verify-artifact", flag.ContinueOnError)
	pubArg := fs.String("pub", "", "公钥 Base64、公钥文件路径或 @embedded（客户端内置受信任公钥）")
	sig := fs.String("sig", "", "待验签名")
	product := fs.String("product", "", "产品名")
	version := fs.String("version", "", "版本号")
	platform := fs.String("platform", "", "平台")
	arch := fs.String("arch", "", "架构")
	filePath := fs.String("file", "", "产物文件路径")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pubArg == "" || *sig == "" || *filePath == "" {
		return fmt.Errorf("需要 --pub、--sig 与 --file")
	}
	pubs := TrustedReleasePublicKeys
	if *pubArg != "@embedded" {
		pubRaw, err := resolvePubKeyArg(*pubArg)
		if err != nil {
			return err
		}
		pubs = []string{pubRaw}
	}
	if len(pubs) == 0 {
		return fmt.Errorf("缺少受信任发布公钥")
	}
	meta, err := buildSignMetaFromFile(*product, *version, *platform, *arch, *filePath)
	if err != nil {
		return err
	}
	if err := VerifyArtifactSignature(*sig, meta, pubs); err != nil {
		return err
	}
	fmt.Println("OK")
	return nil
}

func cliSignFile(args []string) error {
	fs := flag.NewFlagSet("sign-file", flag.ContinueOnError)
	keyPath := fs.String("key", "", "密钥路径")
	filePath := fs.String("file", "", "文件路径")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" || *filePath == "" {
		return fmt.Errorf("需要 --key 与 --file")
	}
	rawKey, err := LoadKeyFile(*keyPath)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(*filePath)
	if err != nil {
		return err
	}
	sig, err := SignFileBytes(rawKey, data)
	if err != nil {
		return err
	}
	fmt.Println(sig)
	return nil
}

func cliVerifyFile(args []string) error {
	fs := flag.NewFlagSet("verify-file", flag.ContinueOnError)
	pubArg := fs.String("pub", "", "公钥 Base64 或公钥文件路径")
	sig := fs.String("sig", "", "待验签名")
	filePath := fs.String("file", "", "文件路径")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pubArg == "" || *sig == "" || *filePath == "" {
		return fmt.Errorf("需要 --pub、--sig 与 --file")
	}
	pubRaw, err := resolvePubKeyArg(*pubArg)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(*filePath)
	if err != nil {
		return err
	}
	if err := VerifyFileBytesSignature(*sig, data, []string{pubRaw}); err != nil {
		return err
	}
	fmt.Println("OK")
	return nil
}

func buildSignMetaFromFile(product, version, platform, arch, filePath string) (ArtifactSignMeta, error) {
	st, err := os.Stat(filePath)
	if err != nil {
		return ArtifactSignMeta{}, err
	}
	sum, err := sha256File(filePath)
	if err != nil {
		return ArtifactSignMeta{}, err
	}
	return ArtifactSignMeta{
		Product:  product,
		Version:  version,
		Platform: platform,
		Arch:     arch,
		Filename: filepath.Base(filePath),
		Size:     st.Size(),
		SHA256:   sum,
	}, nil
}

func resolvePubKeyArg(arg string) (string, error) {
	if st, err := os.Stat(arg); err == nil && !st.IsDir() {
		return LoadKeyFile(arg)
	}
	return strings.TrimSpace(arg), nil
}
