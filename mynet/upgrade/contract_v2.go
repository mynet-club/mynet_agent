package upgrade

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

const (
	// ContractV2Schema v2.1 包清单与索引唯一支持的 schema 版本。
	ContractV2Schema = 2

	// DomainPackageManifestV2 包内 MANIFEST.json 原始字节签名域。
	DomainPackageManifestV2 = "mynet-pkg-manifest-v2"

	// DomainPackageIndexV2 CTL 小包索引 /d/{package}/manifest.json 原始字节签名域。
	DomainPackageIndexV2 = "mynet-index-v2"

	// DomainBundleManifestV2 CTL 发行基线 /d/{edition}/bundle-manifest.json 原始字节签名域。
	DomainBundleManifestV2 = "mynet-bundle-manifest-v2"
)

// LogicalPackagesV2 v2.1 规范定义的 8 个逻辑包标识。
var LogicalPackagesV2 = map[string]bool{
	"mynet-updater":  true,
	"mynet-desktop":  true,
	"mynet-tray":     true,
	"luci-app-mynet": true,
	"mynet-agent":    true,
	"mynet-gui":      true,
	"gnb":            true,
	"utc-client":     true,
}

// AllowedRestartServicesV2 install.restart 允许声明的服务白名单。
var AllowedRestartServicesV2 = map[string]bool{
	"mynetd":        true,
	"gnb":           true,
	"utcd":          true,
	"utc-edge":      true,
	"mynet-tray":    true,
	"mynet-desktop": true,
	"rpcd":          true,
}

// LegacyProductMapping 描述旧产品 ID 到 v2.1 逻辑包或发行版的显式映射。
type LegacyProductMapping struct {
	TargetKind string // edition | package | optional_third_party
	TargetID   string
	Status     string // active_edition | active_package | alias_transition | optional_plugin | retired
}

var legacyProductMappingsV2 = map[string]LegacyProductMapping{
	"mynet":         {TargetKind: "edition", TargetID: "mynet", Status: "active_edition"},
	"mynet-lite":    {TargetKind: "edition", TargetID: "mynet-lite", Status: "active_edition"},
	"mynet-cli":     {TargetKind: "edition", TargetID: "mynet-cli", Status: "active_edition"},
	"gnb":           {TargetKind: "package", TargetID: "gnb", Status: "active_package"},
	"utc":           {TargetKind: "package", TargetID: "utc-client", Status: "alias_transition"},
	"luci":          {TargetKind: "package", TargetID: "luci-app-mynet", Status: "alias_transition"},
	"proxy":         {TargetKind: "optional_third_party", TargetID: "mihomo", Status: "optional_plugin"},
	"mynet_agent":   {TargetKind: "edition", TargetID: "mynet-cli", Status: "retired"},
	"mynet_lite":    {TargetKind: "edition", TargetID: "mynet-lite", Status: "retired"},
	"mynet_desktop": {TargetKind: "edition", TargetID: "mynet", Status: "retired"},
	"tui":           {TargetKind: "edition", TargetID: "mynet-cli", Status: "retired"},
	"client":        {TargetKind: "edition", TargetID: "mynet-cli", Status: "retired"},
	"lua":           {TargetKind: "package", TargetID: "luci-app-mynet", Status: "retired"},
}

// ResolveLegacyProduct 查询显式旧产品 ID 映射（禁止据文件名推断产品）。
func ResolveLegacyProduct(id string) (LegacyProductMapping, bool) {
	m, ok := legacyProductMappingsV2[strings.TrimSpace(id)]
	return m, ok
}

// SemVerV2 表示经 v2.1 规范解析并归一化后的版本号。
type SemVerV2 struct {
	Major      int64
	Minor      int64
	Patch      int64
	Fourth     int64
	HasFourth  bool
	Prerelease []string
	Build      string
	Legacy     bool
	Normalized string
}

var (
	reSemVerStrictV2 = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z.-]+))?$`)
	reBuildMetaV2    = regexp.MustCompile(`^[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*$`)
	rePreIdentV2     = regexp.MustCompile(`^[0-9A-Za-z-]+$`)
	reLegacyGNBV2    = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.([A-Za-z][A-Za-z0-9]*)$`)
	reLegacyFourV2   = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	reLegacyTwoV2    = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	reRangeClauseV2  = regexp.MustCompile(`^(>=|<=|==|!=|>|<|=)(.+)$`)
	reCommit40V2     = regexp.MustCompile(`^[0-9a-f]{40}$`)
	reSHA256HexV2    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ParseVersionV2 按 v2.1 规范解析版本号。
// allowLegacy=true 时兼容 GNB v1.6.0.a、历史 4 段纯数字 v0.9.8.10 与 2 段 v1.2；
// 无法识别的格式一律报错，禁止静默返回 0 或自动替换。
func ParseVersionV2(raw string, allowLegacy bool) (SemVerV2, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return SemVerV2{}, fmt.Errorf("version: 空版本号")
	}
	if strings.ContainsRune(s, '_') {
		return SemVerV2{}, fmt.Errorf("version: 禁止包含下划线: %q", raw)
	}
	if s[0] == 'v' || s[0] == 'V' {
		s = s[1:]
		if s == "" || s[0] == 'v' || s[0] == 'V' {
			return SemVerV2{}, fmt.Errorf("version: 非法前导 v: %q", raw)
		}
	}

	var build string
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		build = s[idx+1:]
		s = s[:idx]
		if build == "" || !reBuildMetaV2.MatchString(build) {
			return SemVerV2{}, fmt.Errorf("version: 非法构建元数据: %q", raw)
		}
	}

	// Bound core fields consistently even on 32-bit devices.
	for _, field := range strings.Split(strings.SplitN(s, "-", 2)[0], ".") {
		if isDigitsOnly(field) {
			if _, err := strconv.ParseInt(field, 10, 64); err != nil {
				return SemVerV2{}, fmt.Errorf("version: core number out of range")
			}
		}
	}
	if m := reSemVerStrictV2.FindStringSubmatch(s); m != nil {
		pre, err := parsePrereleaseV2(m[4], raw)
		if err != nil {
			return SemVerV2{}, err
		}
		maj, _ := strconv.ParseInt(m[1], 10, 64)
		min, _ := strconv.ParseInt(m[2], 10, 64)
		pat, _ := strconv.ParseInt(m[3], 10, 64)
		norm := fmt.Sprintf("%d.%d.%d", maj, min, pat)
		if len(pre) > 0 {
			norm += "-" + strings.Join(pre, ".")
		}
		return SemVerV2{
			Major:      maj,
			Minor:      min,
			Patch:      pat,
			Prerelease: pre,
			Build:      build,
			Normalized: norm,
		}, nil
	}

	if !allowLegacy {
		return SemVerV2{}, fmt.Errorf("version: 非严格 SemVer 2.0.0: %q", raw)
	}

	if m := reLegacyGNBV2.FindStringSubmatch(s); m != nil {
		maj, _ := strconv.ParseInt(m[1], 10, 64)
		min, _ := strconv.ParseInt(m[2], 10, 64)
		pat, _ := strconv.ParseInt(m[3], 10, 64)
		return SemVerV2{
			Major:      maj,
			Minor:      min,
			Patch:      pat,
			Prerelease: []string{m[4]},
			Build:      build,
			Legacy:     true,
			Normalized: fmt.Sprintf("%d.%d.%d-%s", maj, min, pat, m[4]),
		}, nil
	}

	if m := reLegacyFourV2.FindStringSubmatch(s); m != nil {
		maj, _ := strconv.ParseInt(m[1], 10, 64)
		min, _ := strconv.ParseInt(m[2], 10, 64)
		pat, _ := strconv.ParseInt(m[3], 10, 64)
		fourth, _ := strconv.ParseInt(m[4], 10, 64)
		return SemVerV2{
			Major:      maj,
			Minor:      min,
			Patch:      pat,
			Fourth:     fourth,
			HasFourth:  true,
			Build:      build,
			Legacy:     true,
			Normalized: fmt.Sprintf("%d.%d.%d.%d", maj, min, pat, fourth),
		}, nil
	}

	if m := reLegacyTwoV2.FindStringSubmatch(s); m != nil {
		maj, _ := strconv.ParseInt(m[1], 10, 64)
		min, _ := strconv.ParseInt(m[2], 10, 64)
		return SemVerV2{
			Major:      maj,
			Minor:      min,
			Patch:      0,
			Build:      build,
			Legacy:     true,
			Normalized: fmt.Sprintf("%d.%d.0", maj, min),
		}, nil
	}

	return SemVerV2{}, fmt.Errorf("version: 无法解析版本顺序（禁止自动替换）: %q", raw)
}

func parsePrereleaseV2(preRaw, orig string) ([]string, error) {
	if preRaw == "" {
		return nil, nil
	}
	parts := strings.Split(preRaw, ".")
	for _, p := range parts {
		if p == "" || !rePreIdentV2.MatchString(p) {
			return nil, fmt.Errorf("version: 非法预发布标识: %q", orig)
		}
		if isDigitsOnly(p) && len(p) > 1 && p[0] == '0' {
			return nil, fmt.Errorf("version: 预发布纯数字段禁止前导零: %q", orig)
		}
	}
	return parts, nil
}

func isDigitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// CompareVersionsV2 按 v2.1 规范比较两个版本，返回 -1/0/1；任一版本不可解析则返回错误。
func CompareVersionsV2(a, b string) (int, error) {
	va, err := ParseVersionV2(a, true)
	if err != nil {
		return 0, err
	}
	vb, err := ParseVersionV2(b, true)
	if err != nil {
		return 0, err
	}
	return compareSemVerV2(va, vb), nil
}

func compareSemVerV2(a, b SemVerV2) int {
	for _, pair := range [][2]int64{
		{a.Major, b.Major},
		{a.Minor, b.Minor},
		{a.Patch, b.Patch},
		{a.Fourth, b.Fourth},
	} {
		if pair[0] != pair[1] {
			if pair[0] < pair[1] {
				return -1
			}
			return 1
		}
	}

	if len(a.Prerelease) == 0 && len(b.Prerelease) == 0 {
		return 0
	}
	if len(a.Prerelease) == 0 {
		return 1
	}
	if len(b.Prerelease) == 0 {
		return -1
	}

	n := len(a.Prerelease)
	if len(b.Prerelease) > n {
		n = len(b.Prerelease)
	}
	for i := 0; i < n; i++ {
		if i >= len(a.Prerelease) {
			return -1
		}
		if i >= len(b.Prerelease) {
			return 1
		}
		x, y := a.Prerelease[i], b.Prerelease[i]
		xNum, yNum := isDigitsOnly(x), isDigitsOnly(y)
		switch {
		case xNum && yNum:
			if len(x) != len(y) {
				if len(x) < len(y) {
					return -1
				}
				return 1
			}
			if x != y {
				return strings.Compare(x, y)
			}
		case xNum && !yNum:
			return -1
		case !xNum && yNum:
			return 1
		default:
			if x != y {
				if x < y {
					return -1
				}
				return 1
			}
		}
	}
	return 0
}

// MatchVersionRangeV2 校验版本是否满足逗号分隔的协议版本区间（如 ">=1.6.0,<2.0.0"）。
func MatchVersionRangeV2(version, rangeExpr string) (bool, error) {
	ver, err := ParseVersionV2(version, true)
	if err != nil {
		return false, err
	}
	expr := strings.TrimSpace(rangeExpr)
	if expr == "" {
		return false, fmt.Errorf("range: 协议版本区间为空")
	}

	type clause struct {
		op    string
		bound SemVerV2
	}
	rawClauses := strings.Split(expr, ",")
	clauses := make([]clause, 0, len(rawClauses))
	hasPreOptIn := false

	for _, rc := range rawClauses {
		c := strings.TrimSpace(rc)
		m := reRangeClauseV2.FindStringSubmatch(c)
		if m == nil {
			return false, fmt.Errorf("range: 非法区间约束 %q", rangeExpr)
		}
		bound, err := ParseVersionV2(m[2], false)
		if err != nil {
			return false, fmt.Errorf("range: 非法边界版本 %q: %w", m[2], err)
		}
		if len(bound.Prerelease) > 0 {
			hasPreOptIn = true
		}
		clauses = append(clauses, clause{op: m[1], bound: bound})
	}

	if len(ver.Prerelease) > 0 && !hasPreOptIn {
		return false, nil
	}

	for _, cl := range clauses {
		cmp := compareSemVerV2(ver, cl.bound)
		var ok bool
		switch cl.op {
		case "=", "==":
			ok = cmp == 0
		case "!=":
			ok = cmp != 0
		case ">":
			ok = cmp > 0
		case ">=":
			ok = cmp >= 0
		case "<":
			ok = cmp < 0
		case "<=":
			ok = cmp <= 0
		}
		if !ok {
			return false, nil
		}
	}
	return true, nil
}

// MatchCapabilitiesV2 检查必需能力集合是否为已提供能力集合的子集。
func MatchCapabilitiesV2(provided, required []string) bool {
	set := make(map[string]struct{}, len(provided))
	for _, f := range provided {
		set[f] = struct{}{}
	}
	for _, f := range required {
		if _, ok := set[f]; !ok {
			return false
		}
	}
	return true
}

// PackageTargetV2 描述包的目标平台矩阵属性。
type PackageTargetV2 struct {
	OS                  string `json:"os"`
	Arch                string `json:"arch"`
	Libc                string `json:"libc,omitempty"`
	SDKSeries           string `json:"sdk_series,omitempty"`
	ABI                 string `json:"abi,omitempty"`
	PlatformIndependent bool   `json:"platform_independent,omitempty"`
}

// ProvidedInterfaceV2 描述包对外提供的协议接口与能力。
type ProvidedInterfaceV2 struct {
	Version  string   `json:"version"`
	Features []string `json:"features,omitempty"`
}

// InstallDirectiveV2 描述允许的安装重启/最低升级器需求（禁止任意命令与写入路径）。
type InstallDirectiveV2 struct {
	Restart           []string `json:"restart"`
	MinUpdaterVersion string   `json:"min_updater_version"`
	RebootRequired    bool     `json:"reboot_required"`
}

// ExternalAssetV2 描述随包外部资产的来源与锁定摘要。
type ExternalAssetV2 struct {
	Path            string `json:"path"`
	Source          string `json:"source"`
	UpstreamVersion string `json:"upstream_version,omitempty"`
	SHA256          string `json:"sha256"`
}

// PackageManifestV2 对应包根 MANIFEST.json（schema: 2）。
type PackageManifestV2 struct {
	Schema         int                            `json:"schema"`
	Package        string                         `json:"package"`
	Version        string                         `json:"version"`
	BuildID        string                         `json:"build_id"`
	GitCommit      string                         `json:"git_commit"`
	Target         PackageTargetV2                `json:"target"`
	Provides       map[string]ProvidedInterfaceV2 `json:"provides"`
	Requires       map[string]map[string]any      `json:"requires"`
	Install        InstallDirectiveV2             `json:"install"`
	Files          map[string]string              `json:"files"`
	ExternalAssets []ExternalAssetV2              `json:"external_assets,omitempty"`
	Sources        map[string]string              `json:"sources,omitempty"`
}

// CheckNoDuplicateJSONKeys 严格遍历 JSON Token 流，拒绝任意层级的重复对象键及尾部多余字节。
func CheckNoDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := checkJSONValueNoDup(dec); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("json: 尾部存在多余数据")
	}
	return nil
}

func checkJSONValueNoDup(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("json: 解析失败: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("json: 读取对象键失败: %w", err)
			}
			key, ok := keyTok.(string)
			if !ok {
				return fmt.Errorf("json: 对象键非字符串")
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("json: 发现重复键 %q", key)
			}
			seen[key] = struct{}{}
			if err := checkJSONValueNoDup(dec); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return fmt.Errorf("json: 对象未正确闭合")
		}
	case '[':
		for dec.More() {
			if err := checkJSONValueNoDup(dec); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return fmt.Errorf("json: 数组未正确闭合")
		}
	}
	return nil
}

var contractBuildID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{3,127}$`)
var contractPath = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)

// Decode exact keys before encoding/json can fold case or fill in missing zero values.
func manifestShape(raw []byte) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return err
	}
	installRaw := top["install"]
	for _, key := range []string{"schema", "package", "version", "build_id", "git_commit", "target", "provides", "requires", "install", "files"} {
		if v := top[key]; v == nil || string(v) == "null" {
			return fmt.Errorf("manifest: missing %s", key)
		}
		delete(top, key)
	}
	for key := range top {
		if key != "external_assets" && key != "sources" {
			return fmt.Errorf("manifest: unknown %s", key)
		}
	}
	var install map[string]json.RawMessage
	if err := json.Unmarshal(installRaw, &install); err != nil {
		return err
	}
	if len(install) != 3 {
		return fmt.Errorf("manifest: invalid install fields")
	}
	for _, key := range []string{"restart", "min_updater_version", "reboot_required"} {
		if v := install[key]; v == nil || string(v) == "null" {
			return fmt.Errorf("manifest: missing install.%s", key)
		}
	}
	return nil
}

// ValidatePackageManifestV2Raw 对包内 MANIFEST.json 原始字节执行严格契约校验。
func ValidatePackageManifestV2Raw(raw []byte) (*PackageManifestV2, error) {
	if err := CheckNoDuplicateJSONKeys(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := manifestShape(raw); err != nil {
		return nil, err
	}
	var m PackageManifestV2
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("manifest: 解码失败（可能包含未知字段）: %w", err)
	}
	if m.Schema != ContractV2Schema {
		return nil, fmt.Errorf("manifest: 不支持的 schema 版本 %d（期望 %d）", m.Schema, ContractV2Schema)
	}
	if !LogicalPackagesV2[m.Package] {
		return nil, fmt.Errorf("manifest: 未知逻辑产品标识 %q", m.Package)
	}
	if _, err := ParsePackageVersionV2(m.Package, m.Version); err != nil {
		return nil, fmt.Errorf("manifest: version 非法: %w", err)
	}
	if !contractBuildID.MatchString(m.BuildID) {
		return nil, fmt.Errorf("manifest: build_id 格式错误")
	}
	if !reCommit40V2.MatchString(m.GitCommit) {
		return nil, fmt.Errorf("manifest: git_commit 必须为 40 位小写十六进制")
	}
	if m.Target.OS == "" || m.Target.Arch == "" {
		return nil, fmt.Errorf("manifest: missing os/arch")
	}
	if m.Target.OS == "any" && (!m.Target.PlatformIndependent || m.Target.Arch != "all") {
		return nil, fmt.Errorf("manifest: 平台无关包必须显式声明 os=any, arch=all, platform_independent=true")
	}
	if _, err := ParseVersionV2(m.Install.MinUpdaterVersion, false); err != nil {
		return nil, fmt.Errorf("manifest: install.min_updater_version 非法: %w", err)
	}
	for _, svc := range m.Install.Restart {
		if !AllowedRestartServicesV2[svc] {
			return nil, fmt.Errorf("manifest: install.restart 包含未知服务 %q", svc)
		}
	}
	if len(m.Files) == 0 {
		return nil, fmt.Errorf("manifest: files 不能为空")
	}
	lowerSeen := make(map[string]string, len(m.Files))
	for p, sha := range m.Files {
		if !contractPath.MatchString(p) || strings.HasPrefix(p, "/") || strings.ContainsRune(p, '\\') || strings.EqualFold(p, "MANIFEST.json") || strings.EqualFold(p, "MANIFEST.json.sig") {
			return nil, fmt.Errorf("manifest: files 路径非法 %q", p)
		}
		for _, seg := range strings.Split(p, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return nil, fmt.Errorf("manifest: files 路径含越界或空段 %q", p)
			}
		}
		lp := strings.ToLower(p)
		if prev, exists := lowerSeen[lp]; exists {
			return nil, fmt.Errorf("manifest: files 存在大小写碰撞 %q vs %q", p, prev)
		}
		lowerSeen[lp] = p
		if !reSHA256HexV2.MatchString(sha) {
			return nil, fmt.Errorf("manifest: files[%q] sha256 非法", p)
		}
	}
	for depPkg, reqObj := range m.Requires {
		for k, v := range reqObj {
			if k == "optional" || k == "condition" {
				continue
			}
			vm, ok := v.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("manifest: requires.%s.%s 必须为对象", depPkg, k)
			}
			rng, ok := vm["range"].(string)
			if !ok || rng == "" {
				return nil, fmt.Errorf("manifest: requires.%s.%s 缺少合法 range", depPkg, k)
			}
			if _, err := MatchVersionRangeV2("0.0.0", rng); err != nil {
				return nil, fmt.Errorf("manifest: requires.%s.%s range 语法错误: %w", depPkg, k, err)
			}
		}
	}
	return &m, nil
}

// BuildSigningPayloadV2 构造 v2.1 域隔离待签原始字节（兼顾旧 mynet-release-file-v1）。
func BuildSigningPayloadV2(domain string, raw []byte) ([]byte, error) {
	switch domain {
	case DomainPackageManifestV2, DomainPackageIndexV2, DomainBundleManifestV2:
		buf := make([]byte, 0, len(domain)+1+len(raw))
		buf = append(buf, domain...)
		buf = append(buf, '\n')
		buf = append(buf, raw...)
		return buf, nil
	case FileSignDomain:
		h := sha256.Sum256(raw)
		return []byte(fmt.Sprintf("%s\nsize=%d\nsha256=%s\n", FileSignDomain, len(raw), hex.EncodeToString(h[:]))), nil
	default:
		return nil, fmt.Errorf("sign: 未知签名域 %q", domain)
	}
}

// VerifyRawSignatureV2 按指定签名域对原始字节执行 Ed25519 验签（禁止先重序列化再验签）。
func VerifyRawSignatureV2(domain string, raw []byte, sig string, trustedPubs []string) error {
	payload, err := BuildSigningPayloadV2(domain, raw)
	if err != nil {
		return err
	}
	return verifyRaw(sig, payload, trustedPubs)
}
