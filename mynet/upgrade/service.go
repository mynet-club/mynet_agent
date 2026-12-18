// Package upgrade — D-9 驱动域（列/装/升）。
//
// 与 CLI `mynet update` scope 互补：
//
//	mynet update     → ComponentMynet（agent 自身）
//	mynet driver …   → ComponentGNB / ComponentWireGuard（驱动）
//
// 共用一个实现，两个入口。
package upgrade

import (
	"fmt"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// Component 可升级组件
type Component string

const (
	ComponentMynet     Component = "mynet"
	ComponentGNB       Component = "gnb"
	ComponentWireGuard Component = "wireguard"
	ComponentUTC       Component = "utc"
	ComponentTray      Component = "tray"
)

// ProductName 返回组件在 ctl 分发服务中的标准产品名（参与 Ed25519 签名校验）。
func (c Component) ProductName() string {
	switch c {
	case ComponentMynet:
		return "mynet-cli"
	case ComponentTray:
		return "mynet-lite"
	default:
		return string(c)
	}
}

// Artifact 分发件元数据（来自 ctl 的 apps 索引）
type Artifact struct {
	Component      Component `json:"component"`
	Product        string    `json:"product,omitempty"`
	Version        string    `json:"version"`
	URL            string    `json:"url"`
	Filename       string    `json:"filename,omitempty"`
	Size           int64     `json:"size,omitempty"`
	Checksum       string    `json:"checksum,omitempty"`
	Signature      string    `json:"signature,omitempty"`
	Platform       string    `json:"platform"`
	Channel        string    `json:"channel,omitempty"`
	RolloutPercent int       `json:"rollout_percent,omitempty"`
	MinVersion     string    `json:"min_version,omitempty"`
	Paused         bool      `json:"paused,omitempty"`
	// Ext 文件扩展（zip/tgz/exe/ipk…）；Kind = installer|archive（G4-D4-B）
	Ext  string `json:"ext,omitempty"`
	Kind string `json:"kind,omitempty"`
}

// IsArchive 自更新归档（zip/tgz/tar.gz），不是装机安装包。
func (a Artifact) IsArchive() bool {
	e := strings.ToLower(a.Ext)
	return e == "zip" || e == "tgz" || e == "tar.gz"
}

// IsInstaller 装机包（exe/dmg/pkg/ipk）。
func (a Artifact) IsInstaller() bool {
	e := strings.ToLower(a.Ext)
	return e == "exe" || e == "dmg" || e == "pkg" || e == "ipk"
}

// Service 驱动域服务（与 CLI 共用）
type Service struct {
	// IndexURL 分发索引基址（E-9 SSOT：ctl.mynet.club）
	IndexURL string
	// Fetch 拉索引；测试可注入
	Fetch func(url string) ([]Artifact, error)
	// Install 落盘安装；测试可注入
	Install func(a Artifact) error
}

func NewService(indexURL string) *Service {
	s := &Service{IndexURL: indexURL}
	s.Fetch = func(url string) ([]Artifact, error) {
		c, err := newIndexClient(url, nil)
		if err != nil {
			return nil, err
		}
		return c.fetchAll()
	}
	s.Install = defaultInstall
	return s
}

// List 列出可装/可升驱动
func (s *Service) List() ([]Artifact, error) {
	all, err := s.Fetch(s.IndexURL)
	if err != nil {
		return nil, err
	}
	var drivers []Artifact
	for _, a := range all {
		if a.Component == ComponentGNB || a.Component == ComponentWireGuard {
			drivers = append(drivers, a)
		}
	}
	sort.Slice(drivers, func(i, j int) bool {
		if drivers[i].Component == drivers[j].Component {
			// 同组件按版本降序：必须用语义比较，字典序会把 0.10.0 排在 0.9.0 之后。
			return CompareVersions(drivers[i].Version, drivers[j].Version) > 0
		}
		return drivers[i].Component < drivers[j].Component
	})
	return drivers, nil
}

// Install 安装指定驱动
func (s *Service) InstallDriver(comp Component) error {
	if comp != ComponentGNB && comp != ComponentWireGuard {
		return fmt.Errorf("driver install 仅接受 gnb|wireguard，得到 %q（agent 自更新走 mynet update）", comp)
	}
	all, err := s.Fetch(s.IndexURL)
	if err != nil {
		return err
	}
	host := HostPlatform()
	var candidates []string
	for _, a := range all {
		if a.Component != comp {
			continue
		}
		// 平台匹配：空 = 通用件（历史索引可不带平台），精确命中 = 本机平台。
		// 不匹配不许装 —— 曾经「取组件第一个」会把 openwrt/mips 件装到 amd64 上。
		if a.Platform == "" || a.Platform == host {
			return s.Install(a)
		}
		candidates = append(candidates, a.Version+" ("+a.Platform+")")
	}
	if len(candidates) == 0 {
		return fmt.Errorf("索引中无组件 %s", comp)
	}
	return fmt.Errorf("索引中无 %s 的 %s 平台件；候选：%s", comp, host, strings.Join(candidates, ", "))
}

// Upgrade 升级驱动到索引中最新版
func (s *Service) Upgrade(comp Component) error {
	return s.InstallDriver(comp)
}

var (
	openWrtReleasePath   = "/etc/openwrt_release"
	openWrtOSReleasePath = "/etc/os-release"
	openWrtOpkgFeedsPath = "/etc/opkg/distfeeds.conf"
	openWrtApkReposPaths = []string{
		"/etc/apk/repositories",
		"/etc/apk/repositories.d/distfeeds.list",
	}
	reOpenWrtFeedSeries = regexp.MustCompile(`/releases/([0-9]+\.[0-9]+)(?:\.[0-9]+)?(?:/|$)`)
)

// IsOpenWrtHost 判断当前宿主机是否为 OpenWrt（存在 /etc/openwrt_release）。
func IsOpenWrtHost() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	_, err := os.Stat(openWrtReleasePath)
	return err == nil
}

// HostOpenWrtSeries 按确定性优先级提取 OpenWrt 主次发行系列（如 "23.05"、"24.10"、"25.12"）：
//  1. 显式环境变量覆盖 MYNET_OPENWRT_SERIES（若为合法 major.minor）；
//  2. /etc/openwrt_release 中的 DISTRIB_RELEASE；
//  3. /etc/os-release 中的 VERSION_ID；
//  4. /etc/opkg/distfeeds.conf 与 /etc/apk/repositories* 中的 /releases/<major>.<minor>（多源冲突时返回空串）。
//
// 不将 SNAPSHOT 默认映射为固定系列，不从内核版本猜测，也不硬编码任何第三方固件品牌或机型。
func HostOpenWrtSeries() string {
	if override := strings.TrimSpace(os.Getenv("MYNET_OPENWRT_SERIES")); override != "" {
		if s := parseMajorMinorSeries(override); s != "" {
			return s
		}
	}
	if raw, err := os.ReadFile(openWrtReleasePath); err == nil {
		if s := ParseOpenWrtSeries(string(raw)); s != "" {
			return s
		}
	}
	if raw, err := os.ReadFile(openWrtOSReleasePath); err == nil {
		if s := ParseOSReleaseSeries(string(raw)); s != "" {
			return s
		}
	}
	var feedContents []string
	if raw, err := os.ReadFile(openWrtOpkgFeedsPath); err == nil {
		feedContents = append(feedContents, string(raw))
	}
	for _, p := range openWrtApkReposPaths {
		if raw, err := os.ReadFile(p); err == nil {
			feedContents = append(feedContents, string(raw))
		}
	}
	if len(feedContents) > 0 {
		return ParseOpenWrtFeedsSeries(strings.Join(feedContents, "\n"))
	}
	return ""
}

// HostOpenWrtABI 提取 OpenWrt 宿主机原生包架构标识（如 "aarch64_cortex-a53"、"aarch64_generic"、"x86_64"）。
// 优先采用显式环境变量 MYNET_OPENWRT_ABI，其次读取 /etc/openwrt_release 中的 DISTRIB_ARCH。
func HostOpenWrtABI() string {
	if override := strings.TrimSpace(os.Getenv("MYNET_OPENWRT_ABI")); override != "" {
		override = strings.ToLower(override)
		if reTargetABIV2.MatchString(override) {
			return override
		}
	}
	raw, err := os.ReadFile(openWrtReleasePath)
	if err != nil {
		return ""
	}
	return ParseOpenWrtABI(string(raw))
}

// ParseOpenWrtABI 从 /etc/openwrt_release 内容中提取合法的 DISTRIB_ARCH。
func ParseOpenWrtABI(releaseContent string) string {
	for _, line := range strings.Split(releaseContent, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "DISTRIB_ARCH=") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "DISTRIB_ARCH="))
			val = strings.ToLower(strings.Trim(val, `"'`))
			if reTargetABIV2.MatchString(val) {
				return val
			}
			return ""
		}
	}
	return ""
}

// ParseOpenWrtSeries 从 /etc/openwrt_release 内容或版本号串中提取 major.minor（如 "25.12"）。
func ParseOpenWrtSeries(releaseContent string) string {
	val := strings.TrimSpace(releaseContent)
	for _, line := range strings.Split(releaseContent, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "DISTRIB_RELEASE=") {
			val = strings.TrimSpace(strings.TrimPrefix(line, "DISTRIB_RELEASE="))
			val = strings.Trim(val, `"'`)
			break
		}
	}
	return parseMajorMinorSeries(val)
}

// ParseOSReleaseSeries 从 /etc/os-release 内容中提取 VERSION_ID 对应的 major.minor。
func ParseOSReleaseSeries(content string) string {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "VERSION_ID=") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "VERSION_ID="))
			val = strings.Trim(val, `"'`)
			return parseMajorMinorSeries(val)
		}
	}
	return ""
}

// ParseOpenWrtFeedsSeries 从 opkg distfeeds.conf 或 apk repositories 中提取唯一的 /releases/<major>.<minor>。
// 若无匹配或存在多个冲突的发行系列（如同时混配 23.05 与 24.10），返回空串。
func ParseOpenWrtFeedsSeries(content string) string {
	found := ""
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for _, m := range reOpenWrtFeedSeries.FindAllStringSubmatch(line, -1) {
			if len(m) < 2 {
				continue
			}
			series := m[1]
			if found == "" {
				found = series
			} else if found != series {
				return ""
			}
		}
	}
	return found
}

func parseMajorMinorSeries(val string) string {
	parts := strings.Split(strings.TrimSpace(val), ".")
	if len(parts) < 2 {
		return ""
	}
	major, minor := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
	if major == "" || minor == "" {
		return ""
	}
	for _, ch := range major + minor {
		if ch < '0' || ch > '9' {
			return ""
		}
	}
	return major + "." + minor
}

// HostPlatform 本机平台串（与 ctl 出包命名一致）：
// openwrt/amd64、linux/arm64、darwin/arm64、windows/amd64…
//
// OpenWrt 判定 = linux + /etc/openwrt_release；arch 归一到出包侧命名
// （mipsle→mipsel、mips64le→mips64el、arm→armv7）。
// softfp 变体（mips-softfp 等）无法从 uname 直接区分：精确不到就不装、
// 列候选指因（宁可不装，不装错）。
func HostPlatform() string {
	osName := runtime.GOOS
	if IsOpenWrtHost() {
		osName = "openwrt"
	}
	return osName + "/" + indexArch(runtime.GOARCH)
}

func indexArch(goarch string) string {
	switch goarch {
	case "mipsle":
		return "mipsel"
	case "mips64le":
		return "mips64el"
	case "arm":
		return "armv7"
	default:
		return goarch
	}
}
