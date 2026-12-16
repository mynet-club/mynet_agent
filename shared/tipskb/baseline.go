package tipskb

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// VerifyFileSHA256 计算文件 SHA-256（小写 64 位十六进制），若 expectedSHA256 非空则强制比对一致。
func VerifyFileSHA256(path, expectedSHA256 string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	actual := hex.EncodeToString(h.Sum(nil))
	want := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if want != "" && actual != want {
		return actual, fmt.Errorf("tips-kb sha256 mismatch for %s: got %s, want %s", path, actual, want)
	}
	return actual, nil
}

// DefaultBundledPath 返回安装前缀下随包携带的离线知识库基线路径（<prefix>/share/tips-kb.json）。
func DefaultBundledPath(prefixDir string) string {
	if strings.TrimSpace(prefixDir) == "" {
		return ""
	}
	return filepath.Join(prefixDir, "share", "tips-kb.json")
}

// EnsureBaseline 保证运行态 conf/local/tips_kb.json 具备离线基线：
//   - 若 bundledPath 不存在，返回 (false, nil)（兼容纯 CLI/老环境）。
//   - 若运行态缓存缺失、损坏、为空（version="empty"），或版本落后于随包基线，则将随包基线的原始字节原子写入 conf/local/tips_kb.json，
//     保持与 release-manifest.json 中 tips_kb.sha256 字节级一致且断网立即可用。
func EnsureBaseline(confLocalDir, bundledPath string) (bool, error) {
	if strings.TrimSpace(bundledPath) == "" {
		return false, nil
	}
	raw, err := os.ReadFile(bundledPath)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("tips-kb: 读取随包基线失败: %w", err)
	}
	var bundled Manifest
	if err := json.Unmarshal(raw, &bundled); err != nil {
		return false, fmt.Errorf("tips-kb: 解析随包基线失败: %w", err)
	}
	if err := validate(&bundled); err != nil {
		return false, fmt.Errorf("tips-kb: 随包基线校验失败: %w", err)
	}

	cur, loadErr := Load(confLocalDir)
	needSeed := loadErr != nil || cur == nil || cur.Version == "" || cur.Version == "empty"
	if !needSeed && cur.Version != bundled.Version {
		if cur.GeneratedAt < bundled.GeneratedAt || cur.Version < bundled.Version {
			needSeed = true
		}
	}
	if !needSeed {
		return false, nil
	}

	dst := Path(confLocalDir)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return false, err
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return false, err
	}
	return true, nil
}
