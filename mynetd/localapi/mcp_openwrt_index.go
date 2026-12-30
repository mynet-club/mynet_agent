package localapi

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/mynet-club/mynet_agent/mynet/upgrade" // GUARD-OK 只读签名索引及撤销检查
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// The bundle scope uses Go architecture and an empty ABI for generic x86_64.
// A native installer is not a paired binary replacement or an execution grant.
func openWrtIndexPlan(arch, series, mgr, channel string) netArgs {
	return signedInstallerPlan("openwrt", arch, series, mgr, channel)
}

func signedInstallerPlan(platform, arch, series, mgr, channel string) netArgs {
	result := netArgs{
		"target_os": platform, "arch": arch, "sdk_series": series, "openwrt_pkg_mgr": mgr,
		"channel": channel, "action": "upgrade", "plan_only": true, "artifacts_resolved": false, "source": "v2",
		"steps": []string{"核实原生包归属、可用空间及回滚条件，禁止重装或重新认领。"},
	}
	fail := func(reason string) netArgs { result["warnings"] = []string{reason}; return result }
	native := map[string]string{"amd64": "x86_64", "arm64": "aarch64_generic"}[arch]
	kind := map[string]string{"23.05": "ipk", "24.10": "ipk", "25.12": "apk"}[series]
	libc, product := "musl", "luci-app-mynet"
	if platform == "linux" {
		libc, product, kind = "glibc", "mynet-cli", "tgz"
		series = ""
	} else if native == "" || kind == "" || mgr != map[string]string{"ipk": "opkg", "apk": "apk"}[kind] {
		return fail("请核对 OpenWrt 架构、SDK 系列和包管理器，禁止使用旧分包索引")
	}
	scope := upgrade.IndexScopeV2{Product: "mynet-cli", Channel: channel, Target: upgrade.PackageTargetV2{OS: platform, Arch: arch, Libc: libc, SDKSeries: series}}
	base, state := resolveMCPCTLBaseURL(), utils.StateDir()
	snap, err := upgrade.FetchIndexSnapshotV2(base, state, []upgrade.IndexScopeV2{scope})
	if err != nil {
		return fail(fmt.Sprintf("V2 签名索引不可用：%v", err))
	}
	raw, _ := snap.Document(scope)
	var doc struct {
		Key         string `json:"key_id"`
		Recommended map[string]struct{ Version string }
		Installers  []struct {
			File, Kind, URL, SHA256 string
			Size                    int64
			Sig                     string `json:"signature_ref"`
		}
	}
	if json.Unmarshal(raw, &doc) != nil {
		return fail("V2 索引格式错误")
	}
	var found netArgs
	for _, a := range doc.Installers {
		prefix, suffix := "luci-app-mynet-", "-sdk"+series+"-"+native+"."+kind
		if platform == "linux" {
			prefix, suffix = "mynet-cli_linux_"+arch+"_v", ".tgz"
		}
		if a.Kind != kind || !strings.HasPrefix(a.File, prefix) || !strings.HasSuffix(a.File, suffix) {
			continue
		}
		version := strings.TrimSuffix(strings.TrimPrefix(a.File, prefix), suffix)
		if found != nil || !routerVersion.MatchString(version) || a.URL != "/d/v2/mynet-cli/installers/"+a.File || a.Sig != a.URL+".sig" || a.Size <= 0 || !proofPattern.MatchString(a.SHA256) || snap.CheckActivation(state, scope, a.SHA256, doc.Key) != nil {
			return fail("目标安装包不唯一或未通过索引检查")
		}
		found = netArgs{"product": product, "version": version, "file": a.File, "url": base + a.URL, "sha256": a.SHA256, "size": a.Size, "signature_url": base + a.Sig}
	}
	if found == nil {
		return fail("没有匹配的安装包")
	}
	result["artifacts"] = []netArgs{found}
	result["artifacts_resolved"] = true
	result["recommended_agent"] = doc.Recommended["mynet-agent"].Version
	return result
}

func (s *Server) routerPreview(facts, channel string) netArgs {
	f := strings.Fields(facts)
	if len(f) != 8 || !routerVersion.MatchString(f[7]) {
		return netArgs{"error": "OpenWrt 预检信息不完整"}
	}
	series := upgrade.ParseOpenWrtSeries("DISTRIB_RELEASE='" + f[1] + "'")
	channel, err := s.remoteInstallChannel(channel)
	if err != nil {
		return netArgs{"error": err.Error()}
	}
	r := openWrtIndexPlan(normalizeRemoteArch(f[0]), series, f[2], channel)
	r["state"] = "blocked"
	r["current_agent"] = f[7]
	r["legacy_gnb"] = f[6] == "yes"
	var blockers []string
	if f[0] != "x86_64" || f[2] != "opkg" || f[5] != "no" {
		blockers = append(blockers, "仅支持独立安装的 x86_64 Agent，原生包需由包管理器升级")
	}
	if r["artifacts_resolved"] != true {
		blockers = append(blockers, "未解析到签名安装包")
	} else if cmp, e := upgrade.CompareVersionsV2(r["recommended_agent"].(string), f[7]); e != nil || cmp <= 0 {
		blockers = append(blockers, "未确认更高版本，禁止覆盖")
	}
	if free, err := strconv.ParseInt(f[3], 10, 64); err != nil || free < 98304 {
		blockers = append(blockers, "配套升级要求 /usr/sbin 可用空间至少 98304 KiB")
	}
	if f[4] != "yes" {
		blockers = append(blockers, "缺少 setsid")
	}
	if f[5] == "no" {
		r["migration_required"] = true
	}
	r["available_kib"] = f[3]
	if len(blockers) == 0 {
		r["state"] = "ready_for_preflight"
	}
	r["blockers"] = blockers
	return r
}
