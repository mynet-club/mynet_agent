package upgrade

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	// PackageManifestFilenameV2 包根清单文件名。
	PackageManifestFilenameV2 = "MANIFEST.json"

	// PackageManifestSigFilenameV2 包根分离签名文件名。
	PackageManifestSigFilenameV2 = "MANIFEST.json.sig"

	defaultMaxArchiveBytesV2       int64 = 512 << 20 // 512 MiB
	defaultMaxTotalUnpackedBytesV2 int64 = 512 << 20 // 512 MiB
	defaultMaxSingleFileBytesV2    int64 = 256 << 20 // 256 MiB
	defaultMaxFilesV2              int   = 4096
	defaultMaxManifestBytesV2      int64 = 1 << 20 // 1 MiB
	defaultMaxSigBytesV2           int64 = 4 << 10 // 4 KiB
)

var (
	// ValidTargetCombinationsV2 对齐 PU01 package-contracts-v2.1.json 的合法目标平台矩阵。
	ValidTargetCombinationsV2 = map[string]map[string]bool{
		"linux": {
			"amd64": true, "arm64": true, "armv7": true, "armv7-hardfp": true,
			"armv7-softfp": true, "armv6-softfp": true, "i386": true,
			"mips": true, "mips64": true, "mipsel": true, "mips64el": true,
			"mips-softfp": true, "mipsel-softfp": true, "arm64-softfp": true, "riscv64": true,
		},
		"openwrt": {
			"amd64": true, "arm64": true, "armv7": true, "armv7-hardfp": true,
			"armv7-softfp": true, "armv6-softfp": true, "i386": true,
			"mips": true, "mips64": true, "mipsel": true, "mips64el": true,
			"mips-softfp": true, "mipsel-softfp": true, "mipsel-muslsf": true,
			"arm64-softfp": true, "riscv64": true, "all": true,
		},
		"openwrt-sdk": {
			"amd64": true, "arm64": true, "armv7": true,
			"mips": true, "mips-sf": true, "mipsel": true, "mipsel-sf": true,
		},
		"darwin":  {"amd64": true, "arm64": true},
		"windows": {"amd64": true, "arm64": true},
		"freebsd": {"amd64": true, "arm64": true},
		"openbsd": {"amd64": true, "arm64": true},
		"any":     {"all": true},
	}

	// ValidLibcValuesV2 对齐 PU01 Schema 的 libc 枚举。
	ValidLibcValuesV2 = map[string]bool{
		"glibc":  true,
		"musl":   true,
		"msvc":   true,
		"darwin": true,
		"bsd":    true,
		"none":   true,
	}

	reSDKSeriesV2   = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)
	reTargetABIV2   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,63}$`)
	reFeatureNameV2 = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
	reWinDriveV2    = regexp.MustCompile(`^[A-Za-z]:`)
)

// executableWhitelistByPackageV2 本地产品可执行文件白名单（按包内相对路径）。
// 执行权限由本地白名单决定，绝不盲信归档内权限位或 setuid/setgid 标志。
var executableWhitelistByPackageV2 = map[string]map[string]bool{
	"mynet-agent": {
		"bin/mynet":      true,
		"bin/mynetd":     true,
		"bin/mynet.exe":  true,
		"bin/mynetd.exe": true,
	},
	"gnb": {
		"bin/gnb":            true,
		"bin/gnb_ctl":        true,
		"bin/gnb_es":         true,
		"bin/gnb_crypto":     true,
		"bin/gnb.exe":        true,
		"bin/gnb_ctl.exe":    true,
		"bin/gnb_es.exe":     true,
		"bin/gnb_crypto.exe": true,
	},
	"utc-client": {
		"bin/utcd":         true,
		"bin/utc-edge":     true,
		"bin/utcd.exe":     true,
		"bin/utc-edge.exe": true,
	},
	"mynet-updater": {
		"bin/mynet-updater":     true,
		"bin/mynet-updater.exe": true,
	},
	"mynet-tray": {
		"bin/mynet-tray":     true,
		"bin/mynet_tray":     true,
		"bin/mynet-tray.exe": true,
		"bin/mynet_tray.exe": true,
	},
}

// ExecutableWhitelistForPackageV2 返回指定逻辑包允许赋予可执行权限的相对路径副本。
func ExecutableWhitelistForPackageV2(pkg string) map[string]bool {
	src := executableWhitelistByPackageV2[pkg]
	out := make(map[string]bool, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// SignRawV2 对 v2.1 原始字节按指定 v2 签名域生成 Ed25519 签名（v1:<key_id>:<base64>）。
//
// 兼容边界：
//   - 本函数仅接受 v2 域（mynet-pkg-manifest-v2 / mynet-index-v2 / mynet-bundle-manifest-v2）；
//   - 旧版发布链路继续使用 SignArtifact（mynet-release-artifact-v1）与 SignFileBytes（mynet-release-file-v1），
//     两者域前缀互不重叠，禁止跨域复用签名。
func SignRawV2(privB64, domain string, raw []byte) (string, error) {
	switch domain {
	case DomainPackageManifestV2, DomainPackageIndexV2, DomainBundleManifestV2:
		payload, err := BuildSigningPayloadV2(domain, raw)
		if err != nil {
			return "", err
		}
		return signRaw(privB64, payload)
	default:
		return "", fmt.Errorf("sign-v2: 拒绝非 v2 签名域 %q（旧链路请使用 SignArtifact / SignFileBytes）", domain)
	}
}

// SignPackageManifestV2 校验包内 MANIFEST.json 原始字节后，使用 mynet-pkg-manifest-v2 域签名。
func SignPackageManifestV2(privB64 string, rawManifest []byte) (string, error) {
	m, err := ValidatePackageManifestV2Raw(rawManifest)
	if err != nil {
		return "", fmt.Errorf("sign-manifest-v2: 清单未通过契约校验: %w", err)
	}
	if err := ValidatePackageTargetMatrixV2(m.Target); err != nil {
		return "", fmt.Errorf("sign-manifest-v2: %w", err)
	}
	if err := ValidatePackageProvenanceV2(m); err != nil {
		return "", fmt.Errorf("sign-manifest-v2: %w", err)
	}
	return SignRawV2(privB64, DomainPackageManifestV2, rawManifest)
}

// ValidatePackageTargetMatrixV2 校验目标平台字段是否符合 PU01 目标矩阵与格式约束。
func ValidatePackageTargetMatrixV2(t PackageTargetV2) error {
	arches, ok := ValidTargetCombinationsV2[t.OS]
	if !ok {
		return fmt.Errorf("target: 未知目标系统 %q", t.OS)
	}
	if !arches[t.Arch] {
		return fmt.Errorf("target: 非法目标组合 os=%q arch=%q", t.OS, t.Arch)
	}
	if t.OS == "any" && (!t.PlatformIndependent || t.Arch != "all") {
		return fmt.Errorf("target: 平台无关包必须显式声明 os=any, arch=all, platform_independent=true")
	}
	if t.PlatformIndependent && (t.OS != "any" || t.Arch != "all") {
		return fmt.Errorf("target: platform_independent=true 仅允许用于 os=any, arch=all（实际 os=%q arch=%q）", t.OS, t.Arch)
	}
	if t.Libc != "" && !ValidLibcValuesV2[t.Libc] {
		return fmt.Errorf("target: 未知 libc 值 %q", t.Libc)
	}
	if t.SDKSeries != "" && !reSDKSeriesV2.MatchString(t.SDKSeries) {
		return fmt.Errorf("target: 非法 sdk_series 格式 %q", t.SDKSeries)
	}
	if t.ABI != "" && !reTargetABIV2.MatchString(t.ABI) {
		return fmt.Errorf("target: 非法 abi 格式 %q", t.ABI)
	}
	return nil
}

// MatchPackageTargetV2 检查包声明的 target 是否与当前受信主机目标兼容。
func MatchPackageTargetV2(pkgTarget, hostTarget PackageTargetV2) error {
	if err := ValidatePackageTargetMatrixV2(pkgTarget); err != nil {
		return err
	}
	if hostTarget.OS == "" || hostTarget.Arch == "" {
		return fmt.Errorf("target: 主机目标缺少 os 或 arch")
	}
	if err := ValidatePackageTargetMatrixV2(hostTarget); err != nil {
		return fmt.Errorf("target: 主机目标非法: %w", err)
	}
	// 显式平台无关包（如 mynet-gui）适用于任意合法主机目标。
	if pkgTarget.PlatformIndependent && pkgTarget.OS == "any" && pkgTarget.Arch == "all" {
		return nil
	}
	if pkgTarget.OS != hostTarget.OS || pkgTarget.Arch != hostTarget.Arch {
		return fmt.Errorf("target: 平台不匹配（包=%s/%s，期望=%s/%s）",
			pkgTarget.OS, pkgTarget.Arch, hostTarget.OS, hostTarget.Arch)
	}
	if pkgTarget.Libc != "" && pkgTarget.Libc != "none" && pkgTarget.Libc != hostTarget.Libc {
		return fmt.Errorf("target: libc 不匹配（包=%q，期望=%q）", pkgTarget.Libc, hostTarget.Libc)
	}
	if pkgTarget.SDKSeries != "" && pkgTarget.SDKSeries != hostTarget.SDKSeries {
		return fmt.Errorf("target: sdk_series 不匹配（包=%q，期望=%q）", pkgTarget.SDKSeries, hostTarget.SDKSeries)
	}
	if pkgTarget.ABI != "" && pkgTarget.ABI != hostTarget.ABI {
		return fmt.Errorf("target: abi 不匹配（包=%q，期望=%q）", pkgTarget.ABI, hostTarget.ABI)
	}
	return nil
}

// ValidatePackageProvenanceV2 校验包清单的构建来源、外部资产绑定、对外提供接口与安装字段唯一性。
func ValidatePackageProvenanceV2(m *PackageManifestV2) error {
	if m == nil {
		return fmt.Errorf("provenance: manifest 为空")
	}
	if (m.Target.PlatformIndependent || m.Target.Arch == "all") && m.Package != "mynet-gui" && m.Package != "luci-app-mynet" {
		return fmt.Errorf("target: %s 需要具体平台与架构", m.Package)
	}
	if !contractBuildID.MatchString(m.BuildID) {
		return fmt.Errorf("provenance: build_id 格式非法 %q", m.BuildID)
	}
	if !reCommit40V2.MatchString(m.GitCommit) {
		return fmt.Errorf("provenance: git_commit 必须为 40 位小写十六进制")
	}
	// 校验 provides 接口版本与能力名格式
	for iface, spec := range m.Provides {
		if !reFeatureNameV2.MatchString(iface) {
			return fmt.Errorf("provenance: provides 接口名非法 %q", iface)
		}
		if _, err := ParseVersionV2(spec.Version, false); err != nil {
			return fmt.Errorf("provenance: provides.%s.version 非法: %w", iface, err)
		}
		seenFeat := make(map[string]struct{}, len(spec.Features))
		for _, feat := range spec.Features {
			if !reFeatureNameV2.MatchString(feat) {
				return fmt.Errorf("provenance: provides.%s 包含非法能力名 %q", iface, feat)
			}
			if _, dup := seenFeat[feat]; dup {
				return fmt.Errorf("provenance: provides.%s 包含重复能力 %q", iface, feat)
			}
			seenFeat[feat] = struct{}{}
		}
	}
	// requires 中的嵌套对象经 JSON 解码为 any，需要在信任前检查类型。
	for dep, req := range m.Requires {
		if req == nil {
			return fmt.Errorf("requires.%s 必须为对象", dep)
		}
		for k, v := range req {
			switch k {
			case "optional":
				if _, ok := v.(bool); !ok {
					return fmt.Errorf("requires.%s.optional 必须为布尔值", dep)
				}
			case "condition":
				if val, ok := v.(string); !ok || !reFeatureNameV2.MatchString(val) {
					return fmt.Errorf("requires.%s.condition 非法", dep)
				}
			default:
				obj, ok := v.(map[string]any)
				if !ok {
					return fmt.Errorf("requires.%s.%s 必须为对象", dep, k)
				}
				for field, value := range obj {
					if field == "range" {
						continue
					}
					if field != "features" {
						return fmt.Errorf("requires.%s.%s 未知字段 %s", dep, k, field)
					}
					features, ok := value.([]any)
					if !ok {
						return fmt.Errorf("requires.%s.%s.features 必须为数组", dep, k)
					}
					seen := map[string]bool{}
					for _, item := range features {
						name, ok := item.(string)
						if !ok || !reFeatureNameV2.MatchString(name) || seen[name] {
							return fmt.Errorf("requires.%s.%s 非法或重复能力", dep, k)
						}
						seen[name] = true
					}
				}
			}
		}
	}
	// 校验 install.restart 无重复
	seenSvc := make(map[string]struct{}, len(m.Install.Restart))
	for _, svc := range m.Install.Restart {
		if !AllowedRestartServicesV2[svc] {
			return fmt.Errorf("install: 未知重启服务 %q", svc)
		}
		if _, dup := seenSvc[svc]; dup {
			return fmt.Errorf("install: restart 包含重复服务 %q", svc)
		}
		seenSvc[svc] = struct{}{}
	}
	// 校验 external_assets：每个外部资产必须声明来源、合法摘要，且与 files 中条目完全一致
	seenAsset := make(map[string]struct{}, len(m.ExternalAssets))
	for _, asset := range m.ExternalAssets {
		if err := validateRelativeContractPathV2(asset.Path); err != nil {
			return fmt.Errorf("provenance: external_assets.path 非法 %q: %w", asset.Path, err)
		}
		if strings.TrimSpace(asset.Source) == "" || len(asset.Source) > 256 {
			return fmt.Errorf("provenance: external_assets[%q] 缺少合法 source", asset.Path)
		}
		if !reSHA256HexV2.MatchString(asset.SHA256) {
			return fmt.Errorf("provenance: external_assets[%q] sha256 非法", asset.Path)
		}
		lp := strings.ToLower(asset.Path)
		if _, dup := seenAsset[lp]; dup {
			return fmt.Errorf("provenance: external_assets 重复声明 %q", asset.Path)
		}
		seenAsset[lp] = struct{}{}
		fileSHA, ok := m.Files[asset.Path]
		if !ok {
			return fmt.Errorf("provenance: external_assets[%q] 未在 files 中声明", asset.Path)
		}
		if fileSHA != asset.SHA256 {
			return fmt.Errorf("provenance: external_assets[%q] 摘要与 files 不一致", asset.Path)
		}
	}
	// 校验多仓输入 sources
	for repo, commit := range m.Sources {
		if strings.TrimSpace(repo) == "" {
			return fmt.Errorf("provenance: sources 存在空仓名")
		}
		if !reCommit40V2.MatchString(commit) {
			return fmt.Errorf("provenance: sources[%q] 提交哈希必须为 40 位小写十六进制", repo)
		}
	}
	return nil
}

// ValidateInstallRequirementsV2 校验包清单的安装要求（最低 updater 版本、允许重启服务集合）。
func ValidateInstallRequirementsV2(m *PackageManifestV2, currentUpdaterVersion string, allowedRestartServices []string) error {
	if m == nil {
		return fmt.Errorf("install: manifest 为空")
	}
	minVer, err := ParseVersionV2(m.Install.MinUpdaterVersion, false)
	if err != nil {
		return fmt.Errorf("install: min_updater_version 非法: %w", err)
	}
	if strings.TrimSpace(currentUpdaterVersion) == "" {
		return fmt.Errorf("install: 需要提供当前 updater 版本")
	}
	cur, err := ParseVersionV2(currentUpdaterVersion, false)
	if err != nil {
		return fmt.Errorf("install: 当前 updater 版本非法 %q: %w", currentUpdaterVersion, err)
	}

	if compareSemVerV2(cur, minVer) < 0 {
		return fmt.Errorf("install: 当前 updater 版本 %s 低于包要求 min_updater_version %s",
			cur.Normalized, minVer.Normalized)
	}
	var allowedSet map[string]bool
	if allowedRestartServices != nil {
		allowedSet = make(map[string]bool, len(allowedRestartServices))
		for _, svc := range allowedRestartServices {
			allowedSet[svc] = true
		}
	}
	for _, svc := range m.Install.Restart {
		if !AllowedRestartServicesV2[svc] {
			return fmt.Errorf("install: 不允许的重启服务 %q", svc)
		}
		if allowedSet != nil && !allowedSet[svc] {
			return fmt.Errorf("install: 重启服务 %q 超出当前允许范围", svc)
		}
	}
	return nil
}

// PackageBuildSpecV2 描述打包阶段生成 MANIFEST.json 所需的受控元信息（供 PU03–PU06 复用）。
type PackageBuildSpecV2 struct {
	Package        string
	Version        string
	BuildID        string
	GitCommit      string
	Target         PackageTargetV2
	Provides       map[string]ProvidedInterfaceV2
	Requires       map[string]map[string]any
	Install        InstallDirectiveV2
	ExternalAssets []ExternalAssetV2
	Sources        map[string]string
}

// PackageBuildResultV2 返回已完成清单生成、签名与归档打包的产物信息。
type PackageBuildResultV2 struct {
	ArchivePath    string
	ArchiveSHA256  string
	ArchiveSize    int64
	Manifest       *PackageManifestV2
	ManifestRaw    []byte
	ManifestSHA256 string
	Signature      string
}

// GeneratePackageManifestV2 扫描 payloadDir 生成并严格校验 v2.1 MANIFEST.json 原始字节。
//
// 规则：
//   - 拒绝符号链接、特殊文件、空载荷目录、非法路径字符与大小写碰撞；
//   - 拒绝 payloadDir 中预先夹带 MANIFEST.json / MANIFEST.json.sig；
//   - 所有路径按字典序规范化输出，确保相同输入产出确定性字节。
func GeneratePackageManifestV2(payloadDir string, spec PackageBuildSpecV2) (*PackageManifestV2, []byte, error) {
	if strings.TrimSpace(payloadDir) == "" {
		return nil, nil, fmt.Errorf("build-manifest-v2: payloadDir 不能为空")
	}
	st, err := os.Lstat(payloadDir)
	if err != nil {
		return nil, nil, fmt.Errorf("build-manifest-v2: 读取 payloadDir 失败: %w", err)
	}
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("build-manifest-v2: payloadDir 必须为真实目录")
	}

	files := make(map[string]string)
	lowerSeen := make(map[string]string)

	err = filepath.WalkDir(payloadDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == payloadDir {
			return nil
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(payloadDir, path)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)

		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("build-manifest-v2: 载荷禁止包含符号链接 %q", relSlash)
		}
		if info.IsDir() {
			if err := validateRelativeContractPathV2(relSlash); err != nil {
				return fmt.Errorf("build-manifest-v2: 载荷目录路径非法 %q: %w", relSlash, err)
			}
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("build-manifest-v2: 载荷禁止包含特殊文件 %q（mode=%v）", relSlash, info.Mode())
		}
		if strings.EqualFold(relSlash, PackageManifestFilenameV2) || strings.EqualFold(relSlash, PackageManifestSigFilenameV2) {
			return fmt.Errorf("build-manifest-v2: 载荷目录不得预先包含 %q", relSlash)
		}
		if err := validateRelativeContractPathV2(relSlash); err != nil {
			return fmt.Errorf("build-manifest-v2: 载荷文件路径非法 %q: %w", relSlash, err)
		}
		lp := strings.ToLower(relSlash)
		if prev, dup := lowerSeen[lp]; dup {
			return fmt.Errorf("build-manifest-v2: 载荷存在大小写碰撞 %q vs %q", relSlash, prev)
		}
		lowerSeen[lp] = relSlash

		sum, err := sha256File(path)
		if err != nil {
			return fmt.Errorf("build-manifest-v2: 计算 %q 摘要失败: %w", relSlash, err)
		}
		files[relSlash] = sum
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	if len(files) == 0 {
		return nil, nil, fmt.Errorf("build-manifest-v2: payloadDir 不含任何有效文件")
	}

	provides := spec.Provides
	if provides == nil {
		provides = map[string]ProvidedInterfaceV2{}
	}
	requires := spec.Requires
	if requires == nil {
		requires = map[string]map[string]any{}
	}
	restart := spec.Install.Restart
	if restart == nil {
		restart = []string{}
	}

	m := PackageManifestV2{
		Schema:    ContractV2Schema,
		Package:   spec.Package,
		Version:   spec.Version,
		BuildID:   spec.BuildID,
		GitCommit: spec.GitCommit,
		Target:    spec.Target,
		Provides:  provides,
		Requires:  requires,
		Install: InstallDirectiveV2{
			Restart:           restart,
			MinUpdaterVersion: spec.Install.MinUpdaterVersion,
			RebootRequired:    spec.Install.RebootRequired,
		},
		Files:          files,
		ExternalAssets: spec.ExternalAssets,
		Sources:        spec.Sources,
	}

	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("build-manifest-v2: 序列化失败: %w", err)
	}
	raw = append(raw, '\n')

	validated, err := ValidatePackageManifestV2Raw(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("build-manifest-v2: 生成结果未通过契约校验: %w", err)
	}
	if err := ValidatePackageTargetMatrixV2(validated.Target); err != nil {
		return nil, nil, fmt.Errorf("build-manifest-v2: %w", err)
	}
	if err := ValidatePackageProvenanceV2(validated); err != nil {
		return nil, nil, fmt.Errorf("build-manifest-v2: %w", err)
	}
	return validated, raw, nil
}

// BuildSignedPackageV2 从 payloadDir 生成 MANIFEST.json、签名 MANIFEST.json.sig 并打包为 .tgz/.tar.gz/.zip。
func BuildSignedPackageV2(payloadDir, archivePath string, spec PackageBuildSpecV2, privB64 string) (*PackageBuildResultV2, error) {
	if strings.TrimSpace(archivePath) == "" {
		return nil, fmt.Errorf("build-pkg-v2: archivePath 不能为空")
	}
	manifest, manifestRaw, err := GeneratePackageManifestV2(payloadDir, spec)
	if err != nil {
		return nil, err
	}
	sig, err := SignPackageManifestV2(privB64, manifestRaw)
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll(filepath.Dir(archivePath), 0o755); err != nil {
		return nil, fmt.Errorf("build-pkg-v2: 创建输出目录失败: %w", err)
	}

	relPaths := make([]string, 0, len(manifest.Files))
	for p := range manifest.Files {
		relPaths = append(relPaths, p)
	}
	sort.Strings(relPaths)

	tmpPath := archivePath + ".tmp-" + randomHexV2(6)
	defer os.Remove(tmpPath)

	lower := strings.ToLower(archivePath)
	switch {
	case strings.HasSuffix(lower, ".tgz"), strings.HasSuffix(lower, ".tar.gz"):
		if err := writeSignedTarGzV2(tmpPath, payloadDir, relPaths, manifest, manifestRaw, []byte(sig+"\n")); err != nil {
			return nil, err
		}
	case strings.HasSuffix(lower, ".zip"):
		if err := writeSignedZipV2(tmpPath, payloadDir, relPaths, manifest, manifestRaw, []byte(sig+"\n")); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("build-pkg-v2: 不支持的归档后缀 %q（仅支持 .tgz/.tar.gz/.zip）", filepath.Base(archivePath))
	}

	if err := os.Rename(tmpPath, archivePath); err != nil {
		return nil, fmt.Errorf("build-pkg-v2: 落盘归档失败: %w", err)
	}
	st, err := os.Stat(archivePath)
	if err != nil {
		return nil, fmt.Errorf("build-pkg-v2: 读取归档信息失败: %w", err)
	}
	archiveSHA, err := sha256File(archivePath)
	if err != nil {
		return nil, fmt.Errorf("build-pkg-v2: 计算归档摘要失败: %w", err)
	}
	msum := sha256.Sum256(manifestRaw)

	return &PackageBuildResultV2{
		ArchivePath:    archivePath,
		ArchiveSHA256:  archiveSHA,
		ArchiveSize:    st.Size(),
		Manifest:       manifest,
		ManifestRaw:    manifestRaw,
		ManifestSHA256: hex.EncodeToString(msum[:]),
		Signature:      sig,
	}, nil
}

// 验证写入归档的实际内容与生成清单时一致，输出目录只接收通过校验的归档。
func copyBuildPayloadV2(dst io.Writer, src *os.File, want string) error {
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(dst, h), src); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		return fmt.Errorf("归档过程中载荷已改变")
	}
	return nil
}

func writeSignedTarGzV2(destPath, payloadDir string, relPaths []string, manifest *PackageManifestV2, manifestRaw, sigRaw []byte) error {
	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)

	writeMem := func(name string, data []byte, mode int64) error {
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Typeflag: tar.TypeReg,
			Mode:     mode,
			Size:     int64(len(data)),
		}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}

	if err := writeMem(PackageManifestFilenameV2, manifestRaw, 0o644); err != nil {
		tw.Close()
		gz.Close()
		f.Close()
		return err
	}
	if err := writeMem(PackageManifestSigFilenameV2, sigRaw, 0o644); err != nil {
		tw.Close()
		gz.Close()
		f.Close()
		return err
	}

	execWL := executableWhitelistByPackageV2[manifest.Package]
	for _, rel := range relPaths {
		full := filepath.Join(payloadDir, filepath.FromSlash(rel))
		info, err := os.Lstat(full)
		if err != nil {
			tw.Close()
			gz.Close()
			f.Close()
			return err
		}
		mode := int64(0o644)
		if execWL[rel] {
			mode = 0o755
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:     rel,
			Typeflag: tar.TypeReg,
			Mode:     mode,
			Size:     info.Size(),
		}); err != nil {
			tw.Close()
			gz.Close()
			f.Close()
			return err
		}
		src, err := os.Open(full)
		if err != nil {
			tw.Close()
			gz.Close()
			f.Close()
			return err
		}
		copyErr := copyBuildPayloadV2(tw, src, manifest.Files[rel])
		src.Close()
		if copyErr != nil {
			tw.Close()
			gz.Close()
			f.Close()
			return copyErr
		}
	}

	if err := tw.Close(); err != nil {
		gz.Close()
		f.Close()
		return err
	}
	if err := gz.Close(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func writeSignedZipV2(destPath, payloadDir string, relPaths []string, manifest *PackageManifestV2, manifestRaw, sigRaw []byte) error {
	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	zw := zip.NewWriter(f)

	writeMem := func(name string, data []byte, mode os.FileMode) error {
		hdr := &zip.FileHeader{
			Name:   name,
			Method: zip.Deflate,
		}
		hdr.SetMode(mode)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}

	if err := writeMem(PackageManifestFilenameV2, manifestRaw, 0o644); err != nil {
		zw.Close()
		f.Close()
		return err
	}
	if err := writeMem(PackageManifestSigFilenameV2, sigRaw, 0o644); err != nil {
		zw.Close()
		f.Close()
		return err
	}

	execWL := executableWhitelistByPackageV2[manifest.Package]
	for _, rel := range relPaths {
		full := filepath.Join(payloadDir, filepath.FromSlash(rel))
		mode := os.FileMode(0o644)
		if execWL[rel] {
			mode = 0o755
		}
		hdr := &zip.FileHeader{
			Name:   rel,
			Method: zip.Deflate,
		}
		hdr.SetMode(mode)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			zw.Close()
			f.Close()
			return err
		}
		src, err := os.Open(full)
		if err != nil {
			zw.Close()
			f.Close()
			return err
		}
		copyErr := copyBuildPayloadV2(w, src, manifest.Files[rel])
		src.Close()
		if copyErr != nil {
			zw.Close()
			f.Close()
			return copyErr
		}
	}

	if err := zw.Close(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// UnpackLimitsV2 限制解包阶段的资源上限，防止压缩炸弹、超多文件与超额写入。
type UnpackLimitsV2 struct {
	MaxArchiveBytes       int64
	MaxFiles              int // 载荷文件数及目录数分别不得超过此值。
	MaxTotalUnpackedBytes int64
	MaxSingleFileBytes    int64
	MaxManifestBytes      int64
	MaxSigBytes           int64
}

func (l UnpackLimitsV2) withDefaults() UnpackLimitsV2 {
	if l.MaxArchiveBytes <= 0 {
		l.MaxArchiveBytes = defaultMaxArchiveBytesV2
	}
	if l.MaxFiles <= 0 {
		l.MaxFiles = defaultMaxFilesV2
	}
	if l.MaxTotalUnpackedBytes <= 0 {
		l.MaxTotalUnpackedBytes = defaultMaxTotalUnpackedBytesV2
	}
	if l.MaxSingleFileBytes <= 0 {
		l.MaxSingleFileBytes = defaultMaxSingleFileBytesV2
	}
	if l.MaxManifestBytes <= 0 {
		l.MaxManifestBytes = defaultMaxManifestBytesV2
	}
	if l.MaxSigBytes <= 0 {
		l.MaxSigBytes = defaultMaxSigBytesV2
	}
	return l
}

// StagePackageOptionsV2 定义受控暂存解包与校验参数（供 PU03–PU07 / PU14–PU16 复用）。
type StagePackageOptionsV2 struct {
	// StagingRoot 必填：受控隔离暂存父目录（绝不直接解包到活动安装目录）。
	StagingRoot string
	// ExpectedArchiveSHA256 必填：预期包体 SHA-256（解包前先校验包体摘要）。
	ExpectedArchiveSHA256 string
	// ExpectedTarget 必填：当前受信主机目标（OS/Arch/Libc/SDKSeries/ABI）。
	ExpectedTarget *PackageTargetV2
	// ExpectedPackage 可选：若非空则要求清单 package 完全一致。
	ExpectedPackage string
	// ExpectedVersion 可选：若非空则要求清单 version 完全一致。
	ExpectedVersion string
	// ExpectedBuildID 可选：若非空则要求清单 build_id 完全一致。
	ExpectedBuildID string
	// ExpectedManifestSHA256 可选：若非空则要求原始 MANIFEST.json 字节摘要完全一致（用于索引-包内绑定）。
	ExpectedManifestSHA256 string
	// CurrentUpdaterVersion 必填：校验当前 updater 版本 >= install.min_updater_version。
	CurrentUpdaterVersion string
	// AllowedRestartServices 可选：收窄允许的 install.restart 服务范围；nil 使用全局白名单，显式空列表禁止所有重启。
	AllowedRestartServices []string
	// TrustedPublicKeys 受信任发布公钥列表；为空时回退 TrustedReleasePublicKeys（不含测试公钥）。
	TrustedPublicKeys []string
	// Limits 解包资源上限；零值字段自动使用安全默认上限。
	Limits UnpackLimitsV2
}

// StagedPackageV2 表示已完整通过摘要、签名、契约与文件集校验的隔离暂存事务。
type StagedPackageV2 struct {
	StageDir           string
	PayloadDir         string
	ArchiveSHA256      string
	ArchiveSize        int64
	ManifestSHA256     string
	ManifestRaw        []byte
	Signature          string
	Manifest           *PackageManifestV2
	FileCount          int
	TotalUnpackedBytes int64
}

// Cleanup 删除当前暂存事务目录。
func (s *StagedPackageV2) Cleanup() error {
	if s == nil || strings.TrimSpace(s.StageDir) == "" {
		return nil
	}
	return os.RemoveAll(s.StageDir)
}

// VerifyAndStagePackageV2 执行 v2.1 安全解包与暂存校验事务：
//  1. 校验选项与受信任目标/预期包体摘要；
//  2. 先验归档大小，创建私有事务目录；
//  3. 限长复制并核验包体 SHA-256（失败清理整个事务，不解包）；
//  4. 受限解包（拒绝越界、重复路径、大小写碰撞、软硬链接、特殊文件与超额解压）；
//  5. 先对原始 MANIFEST.json 字节执行 mynet-pkg-manifest-v2 域 Ed25519 验签（禁止重序列化验签）；
//  6. 严格校验清单 Schema、重复键、目标平台、安装要求、构建来源与外部资产；
//  7. 精确核对文件集合（无缺失、无多件）及每个文件 SHA-256，并按本地白名单收敛文件权限；
//  8. 全过程绝不执行包内任何程序，绝不触碰活动目录、用户配置或设备密钥。
func VerifyAndStagePackageV2(archivePath string, opts StagePackageOptionsV2) (*StagedPackageV2, error) {
	if strings.TrimSpace(archivePath) == "" {
		return nil, fmt.Errorf("stage-v2: archivePath 不能为空")
	}
	if strings.TrimSpace(opts.StagingRoot) == "" {
		return nil, fmt.Errorf("stage-v2: StagingRoot 不能为空")
	}
	wantArchiveSHA := normalizeChecksum(opts.ExpectedArchiveSHA256)
	if !reSHA256HexV2.MatchString(wantArchiveSHA) {
		return nil, fmt.Errorf("stage-v2: ExpectedArchiveSHA256 必须为 64 位十六进制 SHA-256")
	}
	if opts.ExpectedTarget == nil {
		return nil, fmt.Errorf("stage-v2: ExpectedTarget 不能为空")
	}
	if err := ValidatePackageTargetMatrixV2(*opts.ExpectedTarget); err != nil {
		return nil, fmt.Errorf("stage-v2: ExpectedTarget 非法: %w", err)
	}

	pubs := opts.TrustedPublicKeys
	if len(pubs) == 0 {
		pubs = TrustedReleasePublicKeys
	}
	if len(pubs) == 0 {
		return nil, fmt.Errorf("stage-v2: 未配置受信任公钥")
	}

	limits := opts.Limits.withDefaults()

	// 1. 解包前先检查归档类型和大小上限
	archInfo, err := os.Lstat(archivePath)
	if err != nil {
		return nil, fmt.Errorf("stage-v2: 读取归档失败: %w", err)
	}
	if !archInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("stage-v2: 归档路径必须为普通文件")
	}
	if archInfo.Size() <= 0 || archInfo.Size() > limits.MaxArchiveBytes {
		return nil, fmt.Errorf("stage-v2: 归档大小 %d 超出允许范围 (1..%d)", archInfo.Size(), limits.MaxArchiveBytes)
	}
	// 在私有事务目录中生成限长快照，解包只读取实际计算摘要的字节。

	// 2. 创建独立隔离暂存目录，失败路径统一彻底清理
	if err := os.MkdirAll(opts.StagingRoot, 0o700); err != nil {
		return nil, fmt.Errorf("stage-v2: 创建暂存根目录失败: %w", err)
	}
	rootInfo, err := os.Lstat(opts.StagingRoot)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("stage-v2: 暂存根必须为真实目录")
	}
	txDir, err := os.MkdirTemp(opts.StagingRoot, "tx-v2-*")
	if err != nil {
		return nil, fmt.Errorf("stage-v2: 创建隔离暂存事务目录失败: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(txDir)
		}
	}()

	snapshot, err := snapshotArchiveV2(archivePath, txDir, archInfo, wantArchiveSHA)
	if err != nil {
		return nil, fmt.Errorf("stage-v2: %w", err)
	}
	payloadDir := filepath.Join(txDir, "payload")
	if err := os.MkdirAll(payloadDir, 0o755); err != nil {
		return nil, fmt.Errorf("stage-v2: 创建载荷暂存目录失败: %w", err)
	}

	// 3. 安全解包（仅解出普通文件与目录，记录原始清单/签名与每个文件实时 SHA-256）
	unpacked, err := unpackArchiveIsolatedV2(snapshot, payloadDir, limits)
	if err != nil {
		return nil, fmt.Errorf("stage-v2: %w", err)
	}
	if err := os.Remove(snapshot); err != nil {
		return nil, fmt.Errorf("stage-v2: 清除包体快照失败: %w", err)
	}
	if !unpacked.hasManifest {
		return nil, fmt.Errorf("stage-v2: 包内缺少 %s", PackageManifestFilenameV2)
	}
	if !unpacked.hasSig {
		return nil, fmt.Errorf("stage-v2: 包内缺少 %s", PackageManifestSigFilenameV2)
	}

	// 4. 先验原始 MANIFEST.json 字节签名（禁止解析后重序列化再验签）
	sigStr := strings.TrimSpace(string(unpacked.sigRaw))
	if err := VerifyRawSignatureV2(DomainPackageManifestV2, unpacked.manifestRaw, sigStr, pubs); err != nil {
		return nil, fmt.Errorf("stage-v2: 清单验签失败: %w", err)
	}

	msum := sha256.Sum256(unpacked.manifestRaw)
	gotManifestSHA := hex.EncodeToString(msum[:])
	if opts.ExpectedManifestSHA256 != "" {
		wantManifestSHA := normalizeChecksum(opts.ExpectedManifestSHA256)
		if gotManifestSHA != wantManifestSHA {
			return nil, fmt.Errorf("stage-v2: 原始清单摘要不匹配（期望 %s，实际 %s）", wantManifestSHA, gotManifestSHA)
		}
	}

	// 5. 严格 JSON、契约、目标平台、安装要求与构建来源校验
	manifest, err := ValidatePackageManifestV2Raw(unpacked.manifestRaw)
	if err != nil {
		return nil, fmt.Errorf("stage-v2: %w", err)
	}
	if err := MatchPackageTargetV2(manifest.Target, *opts.ExpectedTarget); err != nil {
		return nil, fmt.Errorf("stage-v2: %w", err)
	}
	if err := ValidatePackageProvenanceV2(manifest); err != nil {
		return nil, fmt.Errorf("stage-v2: %w", err)
	}
	if err := ValidateInstallRequirementsV2(manifest, opts.CurrentUpdaterVersion, opts.AllowedRestartServices); err != nil {
		return nil, fmt.Errorf("stage-v2: %w", err)
	}
	if opts.ExpectedPackage != "" && manifest.Package != opts.ExpectedPackage {
		return nil, fmt.Errorf("stage-v2: 包产品标识不匹配（包=%q，期望=%q）", manifest.Package, opts.ExpectedPackage)
	}
	if opts.ExpectedVersion != "" && manifest.Version != opts.ExpectedVersion {
		return nil, fmt.Errorf("stage-v2: 包版本不匹配（包=%q，期望=%q）", manifest.Version, opts.ExpectedVersion)
	}
	if opts.ExpectedBuildID != "" && manifest.BuildID != opts.ExpectedBuildID {
		return nil, fmt.Errorf("stage-v2: 包 build_id 不匹配（包=%q，期望=%q）", manifest.BuildID, opts.ExpectedBuildID)
	}

	// 6. 精确核对文件集合（禁止多件、禁止缺件、逐文件比对 SHA-256）
	for relPath := range unpacked.fileHashes {
		if _, declared := manifest.Files[relPath]; !declared {
			return nil, fmt.Errorf("stage-v2: 存在未声明的额外文件 %q", relPath)
		}
	}
	for relPath, wantSHA := range manifest.Files {
		gotSHA, present := unpacked.fileHashes[relPath]
		if !present {
			return nil, fmt.Errorf("stage-v2: 缺少清单声明文件 %q", relPath)
		}
		if gotSHA != wantSHA {
			return nil, fmt.Errorf("stage-v2: 文件 %q 摘要不匹配（期望 %s，实际 %s）", relPath, wantSHA, gotSHA)
		}
	}

	// 7. 落盘只读清单与签名副本，并按本地白名单收敛载荷文件权限
	if err := os.WriteFile(filepath.Join(txDir, PackageManifestFilenameV2), unpacked.manifestRaw, 0o644); err != nil {
		return nil, fmt.Errorf("stage-v2: 写入暂存清单失败: %w", err)
	}
	if err := os.WriteFile(filepath.Join(txDir, PackageManifestSigFilenameV2), []byte(sigStr+"\n"), 0o644); err != nil {
		return nil, fmt.Errorf("stage-v2: 写入暂存签名失败: %w", err)
	}
	if err := applyStagedPermissionsV2(payloadDir, manifest); err != nil {
		return nil, fmt.Errorf("stage-v2: 收敛暂存权限失败: %w", err)
	}

	committed = true
	return &StagedPackageV2{
		StageDir:           txDir,
		PayloadDir:         payloadDir,
		ArchiveSHA256:      wantArchiveSHA,
		ArchiveSize:        archInfo.Size(),
		ManifestSHA256:     gotManifestSHA,
		ManifestRaw:        unpacked.manifestRaw,
		Signature:          sigStr,
		Manifest:           manifest,
		FileCount:          len(unpacked.fileHashes),
		TotalUnpackedBytes: unpacked.totalBytes,
	}, nil
}

// snapshotArchiveV2 仅在私有事务目录内使用。调用方负责清除整个失败事务。
// 峰值空间需计入一份压缩包。校验时不重开来源，不接受读取期间变长或缩短的归档。
func snapshotArchiveV2(src, dir string, before os.FileInfo, want string) (string, error) {
	suffix := ".tgz"
	switch name := strings.ToLower(src); {
	case strings.HasSuffix(name, ".zip"):
		suffix = ".zip"
	case strings.HasSuffix(name, ".tgz"), strings.HasSuffix(name, ".tar.gz"):
	default:
		return "", fmt.Errorf("不支持的归档格式")
	}
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() || !os.SameFile(before, st) || st.Size() != before.Size() {
		return "", fmt.Errorf("归档已变化")
	}
	out, err := os.CreateTemp(dir, "verified-*"+suffix)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, copyErr := io.CopyN(io.MultiWriter(out, h), in, before.Size())
	closeErr := out.Close()
	if copyErr != nil {
		return "", copyErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	var tail [1]byte
	if n, err := in.Read(tail[:]); n != 0 || err != io.EOF {
		return "", fmt.Errorf("归档长度变化或读取失败")
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		return "", fmt.Errorf("包体 SHA-256 不匹配")
	}
	return out.Name(), nil
}

type unpackedArchiveStateV2 struct {
	hasManifest bool
	manifestRaw []byte
	hasSig      bool
	sigRaw      []byte
	fileHashes  map[string]string
	totalBytes  int64
}

func unpackArchiveIsolatedV2(archivePath, payloadDir string, limits UnpackLimitsV2) (*unpackedArchiveStateV2, error) {
	lower := strings.ToLower(archivePath)
	switch {
	case strings.HasSuffix(lower, ".tgz"), strings.HasSuffix(lower, ".tar.gz"):
		return unpackTarGzIsolatedV2(archivePath, payloadDir, limits)
	case strings.HasSuffix(lower, ".zip"):
		return unpackZipIsolatedV2(archivePath, payloadDir, limits)
	default:
		return nil, fmt.Errorf("不支持的归档格式 %q（仅支持 .tgz/.tar.gz/.zip）", filepath.Base(archivePath))
	}
}

func unpackTarGzIsolatedV2(archivePath, payloadDir string, limits UnpackLimitsV2) (*unpackedArchiveStateV2, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("gzip 解析失败: %w", err)
	}
	defer gz.Close()

	state := &unpackedArchiveStateV2{fileHashes: make(map[string]string)}
	seenExact := make(map[string]struct{})
	seenLower := make(map[string]string)
	seenDirs := make(map[string]string)
	tr := tar.NewReader(gz)

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			// tar 终止标记早于 gzip 校验尾部，继续读到 EOF。容许有限的 tar 零填充。
			const maxPadding = 1 << 20
			rest, err := io.ReadAll(io.LimitReader(gz, maxPadding+1))
			if err != nil {
				return nil, fmt.Errorf("gzip 尾部校验失败: %w", err)
			}
			if len(rest) > maxPadding || len(bytes.Trim(rest, "\x00")) != 0 {
				return nil, fmt.Errorf("tar 尾部数据非法")
			}
			return state, nil
		}
		if err != nil {
			return nil, fmt.Errorf("tar 读取失败: %w", err)
		}

		// 允许 PAX 扩展头（仅元信息），拒绝软硬链接、设备节点、FIFO 等危险类型
		switch hdr.Typeflag {
		case tar.TypeXHeader, tar.TypeXGlobalHeader:
			continue
		case tar.TypeSymlink:
			return nil, fmt.Errorf("拒绝符号链接条目 %q", hdr.Name)
		case tar.TypeLink:
			return nil, fmt.Errorf("拒绝硬链接条目 %q", hdr.Name)
		case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			return nil, fmt.Errorf("拒绝特殊文件条目 %q（type=%q）", hdr.Name, string(hdr.Typeflag))
		case tar.TypeDir, tar.TypeReg, tar.TypeRegA:
			// 合法条目类型
		default:
			return nil, fmt.Errorf("拒绝未知或不支持的 tar 条目类型 %q（%q）", string(hdr.Typeflag), hdr.Name)
		}

		isDir := hdr.Typeflag == tar.TypeDir
		cleanPath, err := validateArchiveEntryPathV2(hdr.Name, isDir)
		if err != nil {
			return nil, err
		}

		if err := recordArchiveEntryPathV2(cleanPath, isDir, seenExact, seenLower, seenDirs); err != nil {
			return nil, err
		}

		if len(seenDirs) > limits.MaxFiles {
			return nil, fmt.Errorf("解包目录数超过上限 %d", limits.MaxFiles)
		}
		if isDir {
			if strings.EqualFold(cleanPath, PackageManifestFilenameV2) || strings.EqualFold(cleanPath, PackageManifestSigFilenameV2) {
				return nil, fmt.Errorf("清单或签名路径不得为目录 %q", cleanPath)
			}
			target, err := safeJoinIsolatedV2(payloadDir, cleanPath)
			if err != nil {
				return nil, err
			}
			if err := os.MkdirAll(target, 0o755); err != nil {
				return nil, err
			}
			continue
		}

		if hdr.Size < 0 {
			return nil, fmt.Errorf("归档条目 %q 声明了非法负大小 %d", cleanPath, hdr.Size)
		}
		if err := extractSingleEntryV2(cleanPath, hdr.Size, tr, payloadDir, limits, state); err != nil {
			return nil, err
		}
	}
}

func unpackZipIsolatedV2(archivePath, payloadDir string, limits UnpackLimitsV2) (*unpackedArchiveStateV2, error) {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return nil, fmt.Errorf("zip 打开失败: %w", err)
	}
	defer zr.Close()

	state := &unpackedArchiveStateV2{fileHashes: make(map[string]string)}
	seenExact := make(map[string]struct{})
	seenLower := make(map[string]string)
	seenDirs := make(map[string]string)

	for _, zf := range zr.File {
		mode := zf.Mode()
		if mode&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("拒绝符号链接条目 %q", zf.Name)
		}
		if mode&(os.ModeDevice|os.ModeCharDevice|os.ModeNamedPipe|os.ModeSocket|os.ModeIrregular) != 0 {
			return nil, fmt.Errorf("拒绝特殊文件条目 %q（mode=%v）", zf.Name, mode)
		}

		isDir := zf.FileInfo().IsDir() || strings.HasSuffix(zf.Name, "/")
		cleanPath, err := validateArchiveEntryPathV2(zf.Name, isDir)
		if err != nil {
			return nil, err
		}
		if err := recordArchiveEntryPathV2(cleanPath, isDir, seenExact, seenLower, seenDirs); err != nil {
			return nil, err
		}

		if len(seenDirs) > limits.MaxFiles {
			return nil, fmt.Errorf("解包目录数超过上限 %d", limits.MaxFiles)
		}
		if isDir {
			if strings.EqualFold(cleanPath, PackageManifestFilenameV2) || strings.EqualFold(cleanPath, PackageManifestSigFilenameV2) {
				return nil, fmt.Errorf("清单或签名路径不得为目录 %q", cleanPath)
			}
			target, err := safeJoinIsolatedV2(payloadDir, cleanPath)
			if err != nil {
				return nil, err
			}
			if err := os.MkdirAll(target, 0o755); err != nil {
				return nil, err
			}
			continue
		}

		if zf.UncompressedSize64 > uint64(limits.MaxSingleFileBytes) {
			return nil, fmt.Errorf("文件 %q 声明解压大小超限（%d > %d）", cleanPath, zf.UncompressedSize64, limits.MaxSingleFileBytes)
		}

		rc, err := zf.Open()
		if err != nil {
			return nil, err
		}
		err = extractSingleEntryV2(cleanPath, int64(zf.UncompressedSize64), rc, payloadDir, limits, state)
		rc.Close()
		if err != nil {
			return nil, err
		}
	}
	return state, nil
}

func extractSingleEntryV2(cleanPath string, declaredSize int64, r io.Reader, payloadDir string, limits UnpackLimitsV2, state *unpackedArchiveStateV2) error {
	// 1. 处理包根 MANIFEST.json 与 MANIFEST.json.sig（不写入 payloadDir）
	if cleanPath == PackageManifestFilenameV2 {
		if declaredSize > limits.MaxManifestBytes {
			return fmt.Errorf("%s 大小超限（%d > %d）", PackageManifestFilenameV2, declaredSize, limits.MaxManifestBytes)
		}
		raw, err := readBoundedBytesV2(r, limits.MaxManifestBytes, PackageManifestFilenameV2)
		if err != nil {
			return err
		}
		state.hasManifest = true
		state.manifestRaw = raw
		return nil
	}
	if cleanPath == PackageManifestSigFilenameV2 {
		if declaredSize > limits.MaxSigBytes {
			return fmt.Errorf("%s 大小超限（%d > %d）", PackageManifestSigFilenameV2, declaredSize, limits.MaxSigBytes)
		}
		raw, err := readBoundedBytesV2(r, limits.MaxSigBytes, PackageManifestSigFilenameV2)
		if err != nil {
			return err
		}
		state.hasSig = true
		state.sigRaw = raw
		return nil
	}
	// 大小写变体（如 manifest.json / MANIFEST.JSON）禁止混入载荷
	if strings.EqualFold(cleanPath, PackageManifestFilenameV2) || strings.EqualFold(cleanPath, PackageManifestSigFilenameV2) {
		return fmt.Errorf("清单或签名文件名大小写非法 %q", cleanPath)
	}

	// 2. 校验文件数量、单文件与总解压上限
	if len(state.fileHashes) >= limits.MaxFiles {
		return fmt.Errorf("解包文件数超过上限 %d", limits.MaxFiles)
	}
	if declaredSize > limits.MaxSingleFileBytes {
		return fmt.Errorf("文件 %q 超过单文件上限 %d 字节", cleanPath, limits.MaxSingleFileBytes)
	}
	remaining := limits.MaxTotalUnpackedBytes - state.totalBytes
	if remaining < 0 {
		return fmt.Errorf("解包总字节数超过上限 %d 字节", limits.MaxTotalUnpackedBytes)
	}
	readLimit := limits.MaxSingleFileBytes
	if remaining < readLimit {
		readLimit = remaining
	}

	target, err := safeJoinIsolatedV2(payloadDir, cleanPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	// 使用 O_EXCL 防止任何意外覆盖已存在文件
	out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("创建暂存文件 %q 失败: %w", cleanPath, err)
	}

	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, h), io.LimitReader(r, readLimit+1))
	closeErr := out.Close()
	if copyErr != nil {
		return fmt.Errorf("写入暂存文件 %q 失败: %w", cleanPath, copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("关闭暂存文件 %q 失败: %w", cleanPath, closeErr)
	}
	if n > limits.MaxSingleFileBytes {
		return fmt.Errorf("文件 %q 实际解压字节数超过单文件上限 %d", cleanPath, limits.MaxSingleFileBytes)
	}
	if state.totalBytes+n > limits.MaxTotalUnpackedBytes {
		return fmt.Errorf("解包总字节数超过上限 %d", limits.MaxTotalUnpackedBytes)
	}

	state.totalBytes += n
	state.fileHashes[cleanPath] = hex.EncodeToString(h.Sum(nil))
	return nil
}

func readBoundedBytesV2(r io.Reader, limit int64, name string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("读取 %s 失败: %w", name, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s 实际字节数超过上限 %d", name, limit)
	}
	return data, nil
}

func validateArchiveEntryPathV2(rawName string, isDir bool) (string, error) {
	if rawName == "" {
		return "", fmt.Errorf("归档存在空路径条目")
	}
	if strings.ContainsRune(rawName, 0) {
		return "", fmt.Errorf("归档路径包含非法 NUL 字节: %q", rawName)
	}
	if strings.ContainsRune(rawName, '\\') {
		return "", fmt.Errorf("归档路径禁止包含反斜杠: %q", rawName)
	}
	if strings.HasPrefix(rawName, "/") || reWinDriveV2.MatchString(rawName) {
		return "", fmt.Errorf("归档路径禁止为绝对路径或盘符路径: %q", rawName)
	}
	trimmed := rawName
	if isDir {
		trimmed = strings.TrimSuffix(trimmed, "/")
	}
	if err := validateRelativeContractPathV2(trimmed); err != nil {
		return "", fmt.Errorf("归档路径非法 %q: %w", rawName, err)
	}
	return trimmed, nil
}

func validateRelativeContractPathV2(p string) error {
	if p == "" {
		return fmt.Errorf("空路径")
	}
	if strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") || strings.ContainsRune(p, '\\') || reWinDriveV2.MatchString(p) {
		return fmt.Errorf("非法绝对/盘符/反斜杠路径")
	}
	if !contractPath.MatchString(p) {
		return fmt.Errorf("包含未允许字符")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || strings.HasSuffix(seg, ".") || !filepath.IsLocal(seg) {
			return fmt.Errorf("包含非法路径段 %q", seg)
		}
	}
	return nil
}

func recordArchiveEntryPathV2(cleanPath string, isDir bool, seenExact map[string]struct{}, seenLower map[string]string, seenDirs map[string]string) error {
	if _, dup := seenExact[cleanPath]; dup {
		return fmt.Errorf("归档存在重复路径 %q", cleanPath)
	}
	lp := strings.ToLower(cleanPath)
	if prev, exists := seenLower[lp]; exists {
		return fmt.Errorf("归档存在大小写路径碰撞 %q vs %q", cleanPath, prev)
	}
	if prevDir, exists := seenDirs[lp]; exists {
		return fmt.Errorf("归档路径与目录冲突 %q vs %q", cleanPath, prevDir)
	}
	// 检查所有父目录分量：禁止隐式目录大小写碰撞（如 bin/mynet 与 Bin/mynetd），禁止父目录与已有文件同名
	dir := filepath.ToSlash(filepath.Dir(cleanPath))
	for dir != "." && dir != "" {
		ld := strings.ToLower(dir)
		if prevDir, exists := seenDirs[ld]; exists && prevDir != dir {
			return fmt.Errorf("归档目录存在大小写碰撞 %q vs %q", dir, prevDir)
		}
		if prevEntry, exists := seenLower[ld]; exists {
			if _, isKnownDir := seenDirs[ld]; !isKnownDir {
				return fmt.Errorf("归档目录与文件冲突 %q vs %q", dir, prevEntry)
			}
		}
		seenDirs[ld] = dir
		dir = filepath.ToSlash(filepath.Dir(dir))
	}
	seenExact[cleanPath] = struct{}{}
	seenLower[lp] = cleanPath
	if isDir {
		seenDirs[lp] = cleanPath
	}
	return nil
}

func safeJoinIsolatedV2(base, relSlash string) (string, error) {
	target := filepath.Join(base, filepath.FromSlash(relSlash))
	rel, err := filepath.Rel(base, target)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("归档路径试图逃出隔离目录: %q", relSlash)
	}
	return target, nil
}

func applyStagedPermissionsV2(payloadDir string, manifest *PackageManifestV2) error {
	execWL := executableWhitelistByPackageV2[manifest.Package]
	for rel := range manifest.Files {
		full := filepath.Join(payloadDir, filepath.FromSlash(rel))
		info, err := os.Lstat(full)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("暂存路径 %q 非普通文件", rel)
		}
		mode := os.FileMode(0o644)
		if execWL[rel] {
			mode = 0o755
		}
		if err := os.Chmod(full, mode); err != nil {
			return err
		}
	}
	return nil
}

func randomHexV2(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
