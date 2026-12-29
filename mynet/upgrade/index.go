package upgrade

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ctl 的分发协议是**两步**（此前 Go 侧只有一个「拉 apps.json 得到 artifacts」的
// 桩，而 apps.json 里根本没有 artifacts —— 所以那个形状从一开始就对不上）：
//
//	GET {base}/d/apps.json                  → 产品清单（products 是 **map**）
//	GET {base}{manifest_url}                → 该产品的 versions[*].artifacts[]
//
// 形状以 **ctl 服务端为准**（ManifestService::getAppsIndex / getManifest）：
//
//	apps.json   : products 是 map，每项只有 name/description/latest/manifest_url
//	              —— 没有 releases[]、没有 checksum、没有 platform/arch
//	manifest    : versions 是 map（版本号 → 该版本的全部 artifacts），
//	              每个 artifact 才有 os/arch/file/url/sha256
//
// 注意 spec/fixtures/apps/apps.json 那份 fixture 写的是「products 是数组、
// 每项带 releases[] 与 checksum」——那是手写的理想形状，与服务端不符。
// 按服务端改 Go 侧，并让测试打真端点（不再读 fixture 后 skip）。

// appsIndex ctl 的 /d/apps.json
type appsIndex struct {
	SchemaVersion string                 `json:"schema_version"`
	Products      map[string]appsProduct `json:"products"`
	// apps 是 v1 扁平格式（外部名 → manifest URL），旧客户端兼容用
	Apps map[string]string `json:"apps"`
}

type appsProduct struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Latest      string `json:"latest"`
	ManifestURL string `json:"manifest_url"`
}

// productManifest ctl 的 /d/{product}/manifest.json
type productManifest struct {
	SchemaVersion string                     `json:"schema_version"`
	Project       string                     `json:"project"`
	LatestStable  string                     `json:"latest_stable"`
	Versions      map[string]manifestVersion `json:"versions"`
}

type manifestVersion struct {
	Channel        string             `json:"channel"`
	RolloutPercent *int               `json:"rollout_percent,omitempty"`
	MinVersion     string             `json:"min_version,omitempty"`
	Paused         bool               `json:"paused,omitempty"`
	Artifacts      []manifestArtifact `json:"artifacts"`
}

type manifestArtifact struct {
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	File      string `json:"file"`
	URL       string `json:"url"`
	Ext       string `json:"ext"`
	Kind      string `json:"kind,omitempty"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature,omitempty"`
}

// productToComponent 把 ctl 的产品（apps.json 的键，即**外部名**）映射到组件。
var productToComponent = map[string]Component{
	"mynet-cli":  ComponentMynet,
	"mynet-lite": ComponentMynet,
	"gnb":        ComponentGNB,
	"wireguard":  ComponentWireGuard,
	"utc":        ComponentUTC,
}

// ignoredProducts 明确列出「看得见但有意不映射」的产品，便于排障时分辨「没映射」与「没发布」。
var ignoredProducts = map[string]string{
	"mynet":         "Tauri 桌面端全功能包（走 Tauri updater，不走 CLI 自更新）",
	"mynet_agent":   "旧版 CLI 命名（已迁移至 mynet-cli）",
	"mynet_lite":    "旧版 Lite 命名（已迁移至 mynet-lite）",
	"mynet_desktop": "旧版桌面端命名（已迁移至 mynet）",
	"tui":           "旧 TUI 客户端",
	"client":        "Node.js 客户端（已退役）",
	"proxy":         "Mihomo 代理管理器",
	"lua":           "OpenWrt 旧版 Lua LuCI 插件",
	"luci":          "OpenWrt LuCI 前端包（走 opkg/apk）",
}

// HTTPDoer 便于测试注入
type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// indexClient 拉分发索引用的 HTTP 客户端。
type indexClient struct {
	hc      HTTPDoer
	base    string
	timeout time.Duration
}

const (
	indexTimeout   = 30 * time.Second
	maxIndexBytes  = 8 << 20 // 索引是元数据，8MB 足够且防异常响应撑爆内存
	maxManifestNum = 64      // 单次 Fetch 最多拉多少个产品的 manifest
)

// newIndexClient 从索引基址（如 https://ctl.mynet.club）构造。
func newIndexClient(rawURL string, hc HTTPDoer) (*indexClient, error) {
	base := strings.TrimRight(strings.TrimSpace(rawURL), "/")
	if base == "" {
		return nil, fmt.Errorf("索引地址为空")
	}
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		return nil, fmt.Errorf("索引地址必须是 http(s)://，得到 %q", base)
	}
	if hc == nil {
		hc = &http.Client{Timeout: indexTimeout}
	}
	return &indexClient{hc: hc, base: base, timeout: indexTimeout}, nil
}

type indexHTTPError struct {
	status  int
	message string
}

func (e *indexHTTPError) Error() string { return e.message }

func (c *indexClient) getBytes(path string) ([]byte, error) {
	url := path
	if !strings.HasPrefix(path, "http://") && !strings.HasPrefix(path, "https://") {
		url = c.base + path
	}

	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("构造请求: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxIndexBytes+1))
	if err != nil {
		return nil, fmt.Errorf("读 %s 响应: %w", url, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &indexHTTPError{resp.StatusCode, fmt.Sprintf("GET %s 返回 %d: %s", url, resp.StatusCode, truncate(string(raw), 200))}
	}
	if len(raw) > maxIndexBytes {
		return nil, fmt.Errorf("索引超过大小限制")
	}
	return raw, nil
}

func (c *indexClient) getJSON(path string, out any) error {
	raw, err := c.getBytes(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("解析 %s: %w（原文 %s）", path, err, truncate(string(raw), 200))
	}
	return nil
}

// fetchAll 按两步协议拉取全部分发件。
func (c *indexClient) fetchAll() ([]Artifact, error) {
	return c.fetchProducts(nil)
}

// FetchProducts restricts both manifest requests and failures to the requested products.
func FetchProducts(index string, products []string) ([]Artifact, error) {
	arts, prodErrs, err := FetchProductsPartial(index, products)
	if err != nil {
		return nil, err
	}
	if len(prodErrs) > 0 {
		keys := make([]string, 0, len(prodErrs))
		for k := range prodErrs {
			keys = append(keys, k)
		}
		sortStrings(keys)
		errs := make([]string, 0, len(keys))
		for _, k := range keys {
			errs = append(errs, fmt.Sprintf("%s: %v", k, prodErrs[k]))
		}
		return arts, fmt.Errorf("manifest fetch failed: %s", strings.Join(errs, "; "))
	}
	return arts, nil
}

// FetchProductsPartial 按产品拉取 manifest，单个产品拉取失败记入 productErrs 而不阻断其他产品。
// 仅当 apps.json 本身不可达或解析失败时返回顶层 error。
func FetchProductsPartial(index string, products []string) ([]Artifact, map[string]error, error) {
	c, err := newIndexClient(index, nil)
	if err != nil {
		return nil, nil, err
	}
	wanted := make(map[string]bool)
	for _, product := range products {
		wanted[product] = true
	}
	return c.fetchProductsPartial(wanted)
}

func (c *indexClient) fetchProducts(wanted map[string]bool) ([]Artifact, error) {
	arts, prodErrs, err := c.fetchProductsPartial(wanted)
	if err != nil {
		return nil, err
	}
	if len(prodErrs) > 0 {
		keys := make([]string, 0, len(prodErrs))
		for k := range prodErrs {
			keys = append(keys, k)
		}
		sortStrings(keys)
		errs := make([]string, 0, len(keys))
		for _, k := range keys {
			errs = append(errs, fmt.Sprintf("%s: %v", k, prodErrs[k]))
		}
		return arts, fmt.Errorf("manifest fetch failed: %s", strings.Join(errs, "; "))
	}
	return arts, nil
}

func (c *indexClient) fetchProductsPartial(wanted map[string]bool) ([]Artifact, map[string]error, error) {
	var idx appsIndex
	if err := c.getJSON("/d/apps.json", &idx); err != nil {
		return nil, nil, fmt.Errorf("拉 apps.json: %w", err)
	}

	keys := make([]string, 0, len(idx.Products))
	for k := range idx.Products {
		if wanted == nil || wanted[k] {
			keys = append(keys, k)
		}
	}
	// 稳定顺序，便于测试与排障
	sortStrings(keys)

	if len(keys) > maxManifestNum {
		keys = keys[:maxManifestNum]
	}

	var out []Artifact
	prodErrs := map[string]error{}
	for _, key := range keys {
		comp, mapped := productToComponent[key]
		if !mapped {
			continue // 有意忽略的产品，见 ignoredProducts
		}
		p := idx.Products[key]
		if p.ManifestURL == "" {
			// 该产品尚未发布（getAppsIndex 会给无 release 的产品留 latest=null）
			continue
		}
		arts, err := c.fetchManifest(comp, p.ManifestURL)
		if err != nil {
			prodErrs[key] = err
			continue
		}
		for i := range arts {
			arts[i].Product = key
		}
		out = append(out, arts...)
	}

	return out, prodErrs, nil
}

// fetchManifest 拉单个产品的 manifest 并展平成 []Artifact。
func (c *indexClient) fetchManifest(comp Component, manifestURL string) ([]Artifact, error) {
	var m productManifest
	if err := c.getJSON(manifestURL, &m); err != nil {
		return nil, err
	}

	var out []Artifact
	for version, mv := range m.Versions {
		rollout := 100
		if mv.RolloutPercent != nil {
			rollout = *mv.RolloutPercent
		}
		channel := strings.TrimSpace(mv.Channel)
		if channel == "" {
			channel = "stable"
		}
		for _, a := range mv.Artifacts {
			if a.URL == "" {
				continue
			}
			arch := a.Arch
			platform := a.OS
			if arch != "" {
				platform = a.OS + "/" + arch
			}
			kind := strings.ToLower(strings.TrimSpace(a.Kind))
			if kind == "" {
				switch strings.ToLower(a.Ext) {
				case "exe", "dmg", "pkg", "ipk":
					kind = "installer"
				case "zip", "tgz", "tar.gz":
					kind = "archive"
				}
			}
			prod := strings.TrimSpace(m.Project)
			if prod == "" {
				prod = comp.ProductName()
			}
			out = append(out, Artifact{
				Component:      comp,
				Product:        prod,
				Version:        version,
				URL:            a.URL,
				Filename:       a.File,
				Size:           a.Size,
				Checksum:       normalizeChecksum(a.SHA256),
				Signature:      strings.TrimSpace(a.Signature),
				Platform:       platform,
				Channel:        channel,
				RolloutPercent: rollout,
				MinVersion:     strings.TrimSpace(mv.MinVersion),
				Paused:         mv.Paused,
				Ext:            strings.ToLower(a.Ext),
				Kind:           kind,
			})
		}
	}
	return out, nil
}

// normalizeChecksum 统一校验和表示：去掉可能的 `sha256:` 前缀，转小写。
func normalizeChecksum(s string) string {
	v := strings.TrimSpace(s)
	v = strings.TrimPrefix(v, "sha256:")
	return strings.ToLower(v)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
