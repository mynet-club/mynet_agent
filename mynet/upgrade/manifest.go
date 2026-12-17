package upgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/mynet-club/mynet_agent/shared/tipskb"
)

// ReleaseManifest Schema 2 全组件版本映射清单（与 mynet_desktop/scripts/build-release-manifest.py 完全同构）。
type ReleaseManifest struct {
	Schema         int                       `json:"schema"`
	ProductVersion string                    `json:"product_version"`
	Semver         string                    `json:"semver"`
	Channel        string                    `json:"channel"`
	ReleasedAt     string                    `json:"released_at"`
	Sources        map[string]map[string]any `json:"sources,omitempty"`
	Components     ReleaseManifestComponents `json:"components"`
}

type ReleaseManifestComponents struct {
	DesktopShell DesktopShellComponent `json:"desktop_shell"`
	Agent        AgentComponent        `json:"agent"`
	EmbeddedGUI  EmbeddedGUIComponent  `json:"embedded_gui"`
	Tray         TrayComponent         `json:"tray"`
	GNB          GNBComponent          `json:"gnb"`
	UTC          UTCComponent          `json:"utc"`
	MCP          MCPComponent          `json:"mcp"`
	TipsKB       TipsKBComponent       `json:"tips_kb"`
}

type DesktopShellPlatform struct {
	InstallerFile     string `json:"installer_file"`
	InstallerSHA256   string `json:"installer_sha256"`
	ExecutableRelpath string `json:"executable_relpath,omitempty"`
	ExecutableSHA256  string `json:"executable_sha256,omitempty"`
}

type DesktopShellComponent struct {
	VersionMode string                          `json:"version_mode"`
	Version     string                          `json:"version"`
	Delivery    string                          `json:"delivery"`
	Platforms   map[string]DesktopShellPlatform `json:"platforms"`
}

type AgentPlatform struct {
	MynetdEmbedSHA256 string `json:"mynetd_embed_sha256,omitempty"`
	MynetdSlimSHA256  string `json:"mynetd_slim_sha256,omitempty"`
	MynetSHA256       string `json:"mynet_sha256,omitempty"`
}

type AgentComponent struct {
	VersionMode string                   `json:"version_mode"`
	Version     string                   `json:"version"`
	Commit      string                   `json:"commit"`
	Delivery    string                   `json:"delivery"`
	Platforms   map[string]AgentPlatform `json:"platforms"`
}

type EmbeddedGUIComponent struct {
	VersionMode   string `json:"version_mode"`
	Version       string `json:"version"`
	Commit        string `json:"commit"`
	GUITreeSHA256 string `json:"gui_tree_sha256"`
	Delivery      string `json:"delivery"`
}

type TrayPlatform struct {
	Binary string `json:"binary"`
	SHA256 string `json:"sha256"`
}

type TrayComponent struct {
	VersionMode     string                  `json:"version_mode"`
	Version         string                  `json:"version"`
	DesktopDelivery string                  `json:"desktop_delivery"`
	LiteDelivery    string                  `json:"lite_delivery"`
	LitePlatforms   map[string]TrayPlatform `json:"lite_platforms,omitempty"`
}

type GNBComponent struct {
	VersionMode string                       `json:"version_mode"`
	Version     string                       `json:"version"`
	Commit      string                       `json:"commit"`
	Delivery    string                       `json:"delivery"`
	Platforms   map[string]map[string]string `json:"platforms"`
}

type UTCPlatform struct {
	Binary string `json:"binary"`
	SHA256 string `json:"sha256"`
}

type UTCComponent struct {
	VersionMode string                 `json:"version_mode"`
	Version     string                 `json:"version"`
	Commit      string                 `json:"commit"`
	Delivery    string                 `json:"delivery"`
	Platforms   map[string]UTCPlatform `json:"platforms"`
}

type MCPComponent struct {
	VersionMode     string `json:"version_mode"`
	ProtocolVersion string `json:"protocol_version"`
	ToolsDigest     string `json:"tools_digest"`
	AgentCommit     string `json:"agent_commit"`
	Delivery        string `json:"delivery"`
}

type TipsKBComponent struct {
	VersionMode    string `json:"version_mode"`
	Version        string `json:"version"`
	SHA256         string `json:"sha256"`
	Delivery       string `json:"delivery"`
	BundledRelpath string `json:"bundled_relpath"`
	RuntimeRelpath string `json:"runtime_relpath"`
	CTLPath        string `json:"ctl_path"`
}

// ClientHello 由 Desktop Tauri 壳（或 Lite 托盘）启动/重连时上报给 mynetd 的真实版本与二进制指纹。
type ClientHello struct {
	ClientType       string `json:"client_type"` // desktop | lite | cli | browser
	DesktopVersion   string `json:"desktop_version,omitempty"`
	DesktopExePath   string `json:"desktop_exe_path,omitempty"`
	DesktopExeSHA256 string `json:"desktop_exe_sha256,omitempty"`
	TrayBundled      bool   `json:"tray_bundled,omitempty"`
	ReportedAt       int64  `json:"reported_at,omitempty"`
}

// ManifestComponentAlignment 单个组件对齐检查结果。
type ManifestComponentAlignment struct {
	Name            string `json:"name"`
	Required        bool   `json:"required"`
	Aligned         bool   `json:"aligned"`
	ExpectedVersion string `json:"expected_version,omitempty"`
	ActualVersion   string `json:"actual_version,omitempty"`
	ExpectedSHA256  string `json:"expected_sha256,omitempty"`
	ActualSHA256    string `json:"actual_sha256,omitempty"`
	Delivery        string `json:"delivery,omitempty"`
	Reason          string `json:"reason,omitempty"`
}

// ManifestAlignmentResult 全组件版本对齐总结果。
type ManifestAlignmentResult struct {
	InstallMode    string                       `json:"install_mode"` // desktop | lite | cli
	ManifestLoaded bool                         `json:"manifest_loaded"`
	ProductVersion string                       `json:"product_version,omitempty"`
	Aligned        bool                         `json:"aligned"`
	Components     []ManifestComponentAlignment `json:"components"`
	Misaligned     []string                     `json:"misaligned,omitempty"`
}

// AlignmentOptions VerifyManifestAlignment 的运行时输入参数。
type AlignmentOptions struct {
	InstallMode        string // desktop | lite | cli
	PlatformKey        string // 如 darwin_arm64 / windows_amd64 / linux_amd64；空则按 runtime 推断
	BinDir             string
	PrefixDir          string
	ConfLocalDir       string
	AgentProduct       string // mynet-lite | mynet-cli
	AgentVersion       string
	GUITreeSHA256      string
	MCPProtocolVersion string
	MCPToolsDigest     string
	ClientHello        *ClientHello
}

// DefaultPlatformKey 返回当前运行平台的 manifest 键名（如 darwin_arm64 / windows_amd64）。
func DefaultPlatformKey() string {
	arch := runtime.GOARCH
	if arch == "mipsle" {
		arch = "mipsel"
	}
	return runtime.GOOS + "_" + arch
}

// VerifyAndParseReleaseManifest 先验 Ed25519 签名再解析 Schema 2 release-manifest.json。
func VerifyAndParseReleaseManifest(raw, sig []byte, trustedPubs []string) (*ReleaseManifest, error) {
	if len(trustedPubs) == 0 {
		trustedPubs = TrustedReleasePublicKeys
	}
	if err := VerifyFileBytesSignature(strings.TrimSpace(string(sig)), raw, trustedPubs); err != nil {
		return nil, fmt.Errorf("release-manifest 验签失败: %w", err)
	}
	var m ReleaseManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("release-manifest JSON 解析失败: %w", err)
	}
	if m.Schema != 2 {
		return nil, fmt.Errorf("release-manifest schema 不支持: %d（期望 2）", m.Schema)
	}
	if strings.TrimSpace(m.ProductVersion) == "" {
		return nil, fmt.Errorf("release-manifest 缺少 product_version")
	}
	return &m, nil
}

// InstalledReleaseManifestPaths 返回随安装器落盘的 release-manifest.json 与 .sig 路径。
func InstalledReleaseManifestPaths(prefixDir string) (manifestPath, sigPath string) {
	base := filepath.Join(prefixDir, "share", "release-manifest.json")
	return base, base + ".sig"
}

// LoadInstalledReleaseManifest 从 <prefix>/share/release-manifest.json[.sig] 读取并验签已安装清单。
// 文件不存在时返回 (nil, os.ErrNotExist)。
func LoadInstalledReleaseManifest(prefixDir string, trustedPubs []string) (*ReleaseManifest, error) {
	mp, sp := InstalledReleaseManifestPaths(prefixDir)
	raw, err := os.ReadFile(mp)
	if err != nil {
		return nil, err
	}
	sig, err := os.ReadFile(sp)
	if err != nil {
		return nil, err
	}
	return VerifyAndParseReleaseManifest(raw, sig, trustedPubs)
}

// VerifyManifestAlignment 逐项核对 8 大组件与目标 release-manifest 的一致性。
func VerifyManifestAlignment(m *ReleaseManifest, opts AlignmentOptions) ManifestAlignmentResult {
	mode := strings.ToLower(strings.TrimSpace(opts.InstallMode))
	if mode == "" {
		if opts.ClientHello != nil && strings.EqualFold(opts.ClientHello.ClientType, "desktop") {
			mode = "desktop"
		} else if opts.AgentProduct == "mynet-lite" {
			mode = "lite"
		} else {
			mode = "cli"
		}
	}
	plat := strings.TrimSpace(opts.PlatformKey)
	if plat == "" {
		plat = DefaultPlatformKey()
	}

	res := ManifestAlignmentResult{
		InstallMode: mode,
	}
	if m == nil {
		res.ManifestLoaded = false
		res.Aligned = false
		res.Misaligned = []string{"release_manifest"}
		return res
	}
	res.ManifestLoaded = true
	res.ProductVersion = m.ProductVersion

	add := func(c ManifestComponentAlignment) {
		res.Components = append(res.Components, c)
		if c.Required && !c.Aligned {
			res.Misaligned = append(res.Misaligned, c.Name)
		}
	}

	// 1. desktop_shell
	ds := ManifestComponentAlignment{
		Name:            "desktop_shell",
		Required:        mode == "desktop",
		ExpectedVersion: m.Components.DesktopShell.Version,
		Delivery:        m.Components.DesktopShell.Delivery,
	}
	if !ds.Required {
		ds.Aligned = true
		ds.Reason = "not applicable in " + mode + " mode"
	} else if opts.ClientHello == nil || !strings.EqualFold(opts.ClientHello.ClientType, "desktop") {
		ds.Aligned = false
		ds.Reason = "waiting for desktop shell client-hello"
	} else {
		ds.ActualVersion = strings.TrimPrefix(strings.TrimSpace(opts.ClientHello.DesktopVersion), "v")
		ds.ActualSHA256 = strings.ToLower(strings.TrimSpace(opts.ClientHello.DesktopExeSHA256))
		platSpec, hasPlat := m.Components.DesktopShell.Platforms[plat]
		if hasPlat {
			ds.ExpectedSHA256 = strings.ToLower(strings.TrimSpace(platSpec.ExecutableSHA256))
		}
		if !sameVersion(ds.ActualVersion, ds.ExpectedVersion) {
			ds.Aligned = false
			ds.Reason = fmt.Sprintf("desktop version mismatch: got %s, want %s", ds.ActualVersion, ds.ExpectedVersion)
		} else if ds.ExpectedSHA256 != "" && ds.ActualSHA256 != "" && ds.ActualSHA256 != ds.ExpectedSHA256 {
			ds.Aligned = false
			ds.Reason = "desktop executable sha256 mismatch"
		} else {
			ds.Aligned = true
		}
	}
	add(ds)

	// 2. agent (mynet + mynetd)
	ag := ManifestComponentAlignment{
		Name:            "agent",
		Required:        true,
		ExpectedVersion: m.Components.Agent.Version,
		ActualVersion:   opts.AgentVersion,
		Delivery:        m.Components.Agent.Delivery,
	}
	if !sameVersion(opts.AgentVersion, m.Components.Agent.Version) {
		ag.Aligned = false
		ag.Reason = fmt.Sprintf("agent version mismatch: got %s, want %s", opts.AgentVersion, m.Components.Agent.Version)
	} else if platSpec, ok := m.Components.Agent.Platforms[plat]; ok && opts.BinDir != "" {
		wantMynetd := platSpec.MynetdEmbedSHA256
		if opts.AgentProduct == "mynet-cli" && platSpec.MynetdSlimSHA256 != "" {
			wantMynetd = platSpec.MynetdSlimSHA256
		}
		ag.ExpectedSHA256 = wantMynetd
		mynetdPath := filepath.Join(opts.BinDir, platformBinName("mynetd", plat))
		actualMynetd, err1 := fileSHA256Hex(mynetdPath)
		ag.ActualSHA256 = actualMynetd
		if err1 != nil {
			ag.Aligned = false
			ag.Reason = "mynetd missing: " + err1.Error()
		} else if wantMynetd != "" && actualMynetd != strings.ToLower(wantMynetd) {
			ag.Aligned = false
			ag.Reason = "mynetd sha256 mismatch"
		} else if platSpec.MynetSHA256 != "" {
			mynetPath := filepath.Join(opts.BinDir, platformBinName("mynet", plat))
			actualMynet, err2 := fileSHA256Hex(mynetPath)
			if err2 != nil {
				ag.Aligned = false
				ag.Reason = "mynet missing: " + err2.Error()
			} else if actualMynet != strings.ToLower(platSpec.MynetSHA256) {
				ag.Aligned = false
				ag.Reason = "mynet sha256 mismatch"
			} else {
				ag.Aligned = true
			}
		} else {
			ag.Aligned = true
		}
	} else {
		ag.Aligned = true
	}
	add(ag)

	// 3. embedded_gui
	guiRequired := mode == "desktop" || opts.AgentProduct == "mynet-lite"
	eg := ManifestComponentAlignment{
		Name:            "embedded_gui",
		Required:        guiRequired,
		ExpectedVersion: m.Components.EmbeddedGUI.Version,
		ActualVersion:   opts.AgentVersion,
		ExpectedSHA256:  strings.ToLower(m.Components.EmbeddedGUI.GUITreeSHA256),
		ActualSHA256:    strings.ToLower(strings.TrimSpace(opts.GUITreeSHA256)),
		Delivery:        m.Components.EmbeddedGUI.Delivery,
	}
	if !guiRequired {
		eg.Aligned = true
		eg.Reason = "slim cli build without embedded gui"
	} else if eg.ExpectedSHA256 == "" {
		eg.Aligned = true
	} else if eg.ActualSHA256 == "" {
		eg.Aligned = false
		eg.Reason = "embedded gui tree_sha256 unavailable"
	} else if eg.ActualSHA256 != eg.ExpectedSHA256 {
		eg.Aligned = false
		eg.Reason = "embedded gui tree_sha256 mismatch"
	} else {
		eg.Aligned = true
	}
	add(eg)

	// 4. tray
	tr := ManifestComponentAlignment{
		Name:            "tray",
		ExpectedVersion: m.Components.Tray.Version,
	}
	if mode == "desktop" {
		tr.Required = true
		tr.Delivery = m.Components.Tray.DesktopDelivery
		if opts.ClientHello != nil && opts.ClientHello.TrayBundled && ds.Aligned {
			tr.Aligned = true
			tr.ActualVersion = ds.ActualVersion
		} else {
			tr.Aligned = false
			tr.Reason = "desktop bundled tray not aligned with desktop_shell"
		}
	} else if mode == "lite" {
		tr.Delivery = m.Components.Tray.LiteDelivery
		if platSpec, ok := m.Components.Tray.LitePlatforms[plat]; ok && opts.BinDir != "" {
			tr.Required = true
			tr.ExpectedSHA256 = strings.ToLower(platSpec.SHA256)
			binName := platSpec.Binary
			if binName == "" {
				binName = platformBinName("mynet_tray", plat)
			}
			actual, err := fileSHA256Hex(filepath.Join(opts.BinDir, binName))
			tr.ActualSHA256 = actual
			if err != nil {
				tr.Aligned = false
				tr.Reason = "mynet_tray missing: " + err.Error()
			} else if tr.ExpectedSHA256 != "" && actual != tr.ExpectedSHA256 {
				tr.Aligned = false
				tr.Reason = "mynet_tray sha256 mismatch"
			} else {
				tr.Aligned = true
				tr.ActualVersion = opts.AgentVersion
			}
		} else {
			tr.Required = false
			tr.Aligned = true
			tr.Reason = "no lite tray binary for platform " + plat
		}
	} else {
		tr.Required = false
		tr.Aligned = true
		tr.Reason = "not applicable in cli mode"
	}
	add(tr)

	// 5. gnb
	gnb := ManifestComponentAlignment{
		Name:            "gnb",
		Required:        true,
		ExpectedVersion: m.Components.GNB.Version,
		Delivery:        m.Components.GNB.Delivery,
	}
	if platFiles, ok := m.Components.GNB.Platforms[plat]; ok && len(platFiles) > 0 && opts.BinDir != "" {
		allOK := true
		for binName, wantSHA := range platFiles {
			actual, err := fileSHA256Hex(filepath.Join(opts.BinDir, binName))
			if err != nil {
				allOK = false
				gnb.Reason = fmt.Sprintf("%s missing: %v", binName, err)
				break
			}
			if wantSHA != "" && actual != strings.ToLower(wantSHA) {
				allOK = false
				gnb.Reason = fmt.Sprintf("%s sha256 mismatch", binName)
				gnb.ExpectedSHA256 = strings.ToLower(wantSHA)
				gnb.ActualSHA256 = actual
				break
			}
		}
		gnb.Aligned = allOK
		if allOK {
			gnb.ActualVersion = m.Components.GNB.Version
		}
	} else {
		gnb.Required = false
		gnb.Aligned = true
		gnb.Reason = "no gnb hashes for platform " + plat
	}
	add(gnb)

	// 6. utc
	utc := ManifestComponentAlignment{
		Name:            "utc",
		ExpectedVersion: m.Components.UTC.Version,
		Delivery:        m.Components.UTC.Delivery,
	}
	if platSpec, ok := m.Components.UTC.Platforms[plat]; ok && opts.BinDir != "" {
		utc.Required = true
		utc.ExpectedSHA256 = strings.ToLower(platSpec.SHA256)
		binName := platSpec.Binary
		if binName == "" {
			binName = platformBinName("utcd", plat)
		}
		actual, err := fileSHA256Hex(filepath.Join(opts.BinDir, binName))
		utc.ActualSHA256 = actual
		if err != nil {
			utc.Aligned = false
			utc.Reason = "utcd missing: " + err.Error()
		} else if utc.ExpectedSHA256 != "" && actual != utc.ExpectedSHA256 {
			utc.Aligned = false
			utc.Reason = "utcd sha256 mismatch"
		} else {
			utc.Aligned = true
			utc.ActualVersion = m.Components.UTC.Version
		}
	} else {
		utc.Required = false
		utc.Aligned = true
		utc.Reason = "no utcd hash for platform " + plat
	}
	add(utc)

	// 7. mcp
	mcp := ManifestComponentAlignment{
		Name:            "mcp",
		Required:        true,
		ExpectedVersion: m.Components.MCP.ProtocolVersion,
		ActualVersion:   opts.MCPProtocolVersion,
		ExpectedSHA256:  strings.ToLower(m.Components.MCP.ToolsDigest),
		ActualSHA256:    strings.ToLower(strings.TrimSpace(opts.MCPToolsDigest)),
		Delivery:        m.Components.MCP.Delivery,
	}
	if m.Components.MCP.ProtocolVersion != "" && opts.MCPProtocolVersion != m.Components.MCP.ProtocolVersion {
		mcp.Aligned = false
		mcp.Reason = fmt.Sprintf("mcp protocol mismatch: got %s, want %s", opts.MCPProtocolVersion, m.Components.MCP.ProtocolVersion)
	} else if mcp.ExpectedSHA256 != "" && mcp.ActualSHA256 != mcp.ExpectedSHA256 {
		mcp.Aligned = false
		mcp.Reason = "mcp tools_digest mismatch"
	} else {
		mcp.Aligned = true
	}
	add(mcp)

	// 8. tips_kb
	kb := ManifestComponentAlignment{
		Name:            "tips_kb",
		Required:        true,
		ExpectedVersion: m.Components.TipsKB.Version,
		ExpectedSHA256:  strings.ToLower(m.Components.TipsKB.SHA256),
		Delivery:        m.Components.TipsKB.Delivery,
	}
	kbPath := ""
	if opts.ConfLocalDir != "" {
		cand := tipskb.Path(opts.ConfLocalDir)
		if _, err := os.Stat(cand); err == nil {
			kbPath = cand
		}
	}
	if kbPath == "" && opts.PrefixDir != "" {
		cand := tipskb.DefaultBundledPath(opts.PrefixDir)
		if _, err := os.Stat(cand); err == nil {
			kbPath = cand
		}
	}
	if kbPath == "" {
		kb.Aligned = false
		kb.Reason = "tips_kb.json missing (neither runtime cache nor bundled baseline found)"
	} else {
		actualSHA, err := tipskb.VerifyFileSHA256(kbPath, "")
		kb.ActualSHA256 = actualSHA
		if err != nil {
			kb.Aligned = false
			kb.Reason = "tips_kb read failed: " + err.Error()
		} else {
			if raw, rerr := os.ReadFile(kbPath); rerr == nil {
				var doc struct {
					Version string `json:"version"`
				}
				if json.Unmarshal(raw, &doc) == nil {
					kb.ActualVersion = doc.Version
				}
			}
			// 若运行态已被 CTL 同步为更新版本，允许版本 >= 清单基线；若同版本或更旧则要求 SHA-256 精确匹配。
			if kb.ActualSHA256 == kb.ExpectedSHA256 {
				kb.Aligned = true
			} else if kb.ActualVersion != "" && kb.ExpectedVersion != "" && kb.ActualVersion > kb.ExpectedVersion {
				kb.Aligned = true
				kb.Reason = "newer tips_kb synced from ctl"
			} else {
				kb.Aligned = false
				kb.Reason = fmt.Sprintf("tips_kb mismatch: version=%s sha256=%s", kb.ActualVersion, kb.ActualSHA256)
			}
		}
	}
	add(kb)

	res.Aligned = len(res.Misaligned) == 0
	return res
}

func platformBinName(name, plat string) string {
	if strings.HasPrefix(plat, "windows_") {
		return name + ".exe"
	}
	return name
}

func fileSHA256Hex(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// OpenWrtBundleManifest 对应 OpenWrt 元包落盘的 /usr/share/mynet/openwrt-bundle.json。
type OpenWrtBundleManifest struct {
	BundleVersion string `json:"bundle_version"`
	LuciVersion   string `json:"luci_version"`
	AgentVersion  string `json:"agent_version"`
	GNBVersion    string `json:"gnb_version"`
	MinAgentVer   string `json:"min_agent_version"`
	MinGNBVer     string `json:"min_gnb_version"`
}

var openWrtBundlePath = "/usr/share/mynet/openwrt-bundle.json"

// LoadOpenWrtBundleManifest 读取 OpenWrt 本机主包版本映射（不存在返回 nil, os.ErrNotExist）。
func LoadOpenWrtBundleManifest() (*OpenWrtBundleManifest, error) {
	raw, err := os.ReadFile(openWrtBundlePath)
	if err != nil {
		return nil, err
	}
	var b OpenWrtBundleManifest
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, err
	}
	return &b, nil
}

// AlignTipsKB 将本机离线知识库 tips-kb.json 拉齐到主应用 release-manifest 指定的版本与 SHA-256。
// 优先使用安装器随包基线（零网络依赖），不命中或缺失时再从 CTL 下载并强校验 SHA-256。
func AlignTipsKB(m *ReleaseManifest, prefixDir, confLocalDir, indexURL string, hc HTTPDoer) (string, error) {
	if confLocalDir == "" {
		return "", fmt.Errorf("tips_kb: confLocalDir 为空")
	}
	wantVer := ""
	wantSHA := ""
	ctlPath := "/d/kb/tips-kb.json"
	if m != nil {
		wantVer = strings.TrimSpace(m.Components.TipsKB.Version)
		wantSHA = strings.ToLower(strings.TrimSpace(m.Components.TipsKB.SHA256))
		if p := strings.TrimSpace(m.Components.TipsKB.CTLPath); p != "" {
			ctlPath = p
		}
	}
	runtimePath := tipskb.Path(confLocalDir)

	if wantSHA != "" {
		if got, err := tipskb.VerifyFileSHA256(runtimePath, ""); err == nil && got == wantSHA {
			return wantVer, nil
		}
	}

	if prefixDir != "" {
		bundled := tipskb.DefaultBundledPath(prefixDir)
		if raw, err := os.ReadFile(bundled); err == nil {
			h := sha256.Sum256(raw)
			gotSHA := hex.EncodeToString(h[:])
			if wantSHA == "" || gotSHA == wantSHA {
				if err := writeAtomicFile(runtimePath, raw, 0o644); err != nil {
					return "", fmt.Errorf("tips_kb: 写入运行态缓存失败: %w", err)
				}
				return extractTipsKBVersion(raw, wantVer), nil
			}
		}
	}

	base := strings.TrimRight(strings.TrimSpace(indexURL), "/")
	if base == "" {
		return "", fmt.Errorf("tips_kb: 本地基线缺失且未配置 CTL 地址")
	}
	url := ctlPath
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		url = base + "/" + strings.TrimLeft(url, "/")
	}
	tmp, err := os.CreateTemp("", "mynet-tipskb-*.json")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	tmp.Close()
	defer os.Remove(tmpPath)

	if err := download(url, tmpPath, hc); err != nil {
		return "", fmt.Errorf("tips_kb: %w", err)
	}
	raw, err := os.ReadFile(tmpPath)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(raw)
	gotSHA := hex.EncodeToString(h[:])
	if wantSHA != "" && gotSHA != wantSHA {
		return "", fmt.Errorf("tips_kb: sha256 不匹配（期望 %s，实际 %s）", wantSHA, gotSHA)
	}
	if err := writeAtomicFile(runtimePath, raw, 0o644); err != nil {
		return "", fmt.Errorf("tips_kb: 落盘失败: %w", err)
	}
	return extractTipsKBVersion(raw, wantVer), nil
}

func extractTipsKBVersion(raw []byte, fallback string) string {
	var doc struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(raw, &doc) == nil && strings.TrimSpace(doc.Version) != "" {
		return strings.TrimSpace(doc.Version)
	}
	return fallback
}

func writeAtomicFile(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
