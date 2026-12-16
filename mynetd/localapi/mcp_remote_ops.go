package localapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mynet-club/mynet_agent/shared/releasepolicy"
)

const (
	defaultMCPCTLBaseURL = "https://ctl.mynet.club"
	mcpCTLTimeout        = 30 * time.Second
	mcpCTLMaxBytes       = 4 << 20
)

// mcpCTLBaseURL 和 mcpCTLClient 为包内可替换钩子，便于单元测试注入 httptest.Server。
var (
	mcpCTLBaseURLOverride string
	mcpCTLHTTPClient      *http.Client
)

type ctlAppsIndex struct {
	Products map[string]struct {
		Latest      string `json:"latest"`
		ManifestURL string `json:"manifest_url"`
	} `json:"products"`
}

type ctlProductManifest struct {
	LatestStable string `json:"latest_stable"`
	Versions     map[string]struct {
		Channel   string            `json:"channel"`
		Paused    bool              `json:"paused"`
		Checksums map[string]string `json:"checksums"`
		Artifacts []struct {
			OS        string `json:"os"`
			Arch      string `json:"arch"`
			File      string `json:"file"`
			URL       string `json:"url"`
			Ext       string `json:"ext"`
			SHA256    string `json:"sha256"`
			Signature string `json:"signature"`
		} `json:"artifacts"`
	} `json:"versions"`
}

type remoteInstallArtifact struct {
	Product string `json:"product"`
	Version string `json:"version"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	File    string `json:"file"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256,omitempty"`
	Signed  bool   `json:"signed"`
}

func mcpRemoteOpsToolDefinitions() []mcpToolDef {
	defs := []mcpToolDef{
		{
			Name:        "get_remote_install_plan",
			Description: "为远端 Linux 或 OpenWrt 节点生成安装、升级或维护方案（只读，不连接 SSH）：实时查询官方仓库返回精确包地址与 SHA256，以及结合网关与「签发一次性认领凭证」的标准执行步骤。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target_os": map[string]any{
						"type":        "string",
						"enum":        []string{"linux", "openwrt"},
						"description": "目标设备系统类型",
					},
					"arch": map[string]any{
						"type":        "string",
						"description": "目标架构（如 amd64 / arm64 / mipsel / x86_64 / aarch64）",
					},
					"action": map[string]any{
						"type":        "string",
						"enum":        []string{"install", "upgrade", "maintain"},
						"description": "操作类型（默认 install）",
					},
					"channel": map[string]any{
						"type":        "string",
						"enum":        []string{"stable", "beta", "dev"},
						"description": "安装包渠道（省略时跟随本机升级渠道）",
					},
					"openwrt_pkg_mgr": map[string]any{
						"type":        "string",
						"enum":        []string{"auto", "opkg", "apk"},
						"description": "OpenWrt 包管理器（23.05/24.10 用 opkg，25.12 用 apk，默认 auto）",
					},
				},
				"required": []string{"target_os", "arch"},
			},
		},
	}
	return append(defs, mcpRemoteDeployToolDefinitions()...)
}

func (s *Server) executeMCPRemoteOpsTool(name string, args map[string]any) (any, bool, bool) {
	if name == "get_remote_install_plan" {
		out, isErr := s.mcpGetRemoteInstallPlan(args)
		return out, isErr, true
	}
	return s.executeMCPRemoteDeployTool(name, args)
}

// Resolve once for the plan, interactive defaults and the confirmed deployment.
func (s *Server) remoteInstallChannel(value any) (string, error) {
	channel := strings.ToLower(strings.TrimSpace(anyToString(value)))
	if channel == "" && s.UpgradeStatus != nil {
		channel = strings.ToLower(strings.TrimSpace(s.UpgradeStatus().Channel))
	}
	switch channel {
	case "":
		return "stable", nil
	case "stable", "beta", "dev":
		return channel, nil
	default:
		return "", fmt.Errorf("channel 仅支持 stable、beta 或 dev")
	}
}

func (s *Server) mcpGetRemoteInstallPlan(args map[string]any) (any, bool) {
	channel, err := s.remoteInstallChannel(args["channel"])
	if err != nil {
		return map[string]any{"error": err.Error()}, true
	}
	targetOS := strings.ToLower(strings.TrimSpace(anyToString(args["target_os"])))
	if targetOS != "linux" && targetOS != "openwrt" {
		return map[string]any{"error": "target_os 仅支持 linux 或 openwrt"}, true
	}

	rawArch := strings.TrimSpace(anyToString(args["arch"]))
	arch := normalizeRemoteArch(rawArch)
	if arch == "" {
		return map[string]any{"error": "arch 必填（如 amd64 / arm64 / mipsel / x86_64 / aarch64）"}, true
	}

	action := strings.ToLower(strings.TrimSpace(anyToString(args["action"])))
	if action == "" {
		action = "install"
	}
	if action != "install" && action != "upgrade" && action != "maintain" {
		return map[string]any{"error": "action 仅支持 install、upgrade 或 maintain"}, true
	}

	pkgMgr := strings.ToLower(strings.TrimSpace(anyToString(args["openwrt_pkg_mgr"])))
	if pkgMgr == "" {
		pkgMgr = "auto"
	}
	if pkgMgr != "auto" && pkgMgr != "opkg" && pkgMgr != "apk" {
		return map[string]any{"error": "openwrt_pkg_mgr 仅支持 auto、opkg 或 apk"}, true
	}

	ctlBase := resolveMCPCTLBaseURL()
	gw := firstGateway()
	products := []string{"mynet-cli", "gnb", "utc"}
	if targetOS == "openwrt" {
		products = []string{"mynet-cli", "gnb", "luci"}
	}

	artifacts, warnings := fetchRemoteArtifacts(context.Background(), ctlBase, products, targetOS, arch, channel, pkgMgr)

	resp := map[string]any{
		"target_os":          targetOS,
		"arch":               arch,
		"action":             action,
		"channel":            channel,
		"gateway":            gw,
		"ctl_base_url":       ctlBase,
		"artifacts_resolved": len(artifacts) > 0,
		"artifacts":          artifacts,
		"preflight_checks":   buildRemotePreflight(targetOS, pkgMgr),
		"steps":              buildRemoteSteps(targetOS, action, pkgMgr, gw, channel),
		"auth_rule":          "严禁拷贝本机 credential.json（已绑定设备指纹）；新装节点在启动 mynetd 后用 node_issue_claim_token 签一次性 token 认领，运行期心跳与配置同步走节点私钥签名，无需登录账号。",
	}
	if action == "upgrade" {
		resp["auth_rule"] = "仅升级已有节点，不重新部署或认领。不得读取、复制、替换原私钥。保留节点 ID 并比对公钥指纹与存储连续性。"
		resp["plan_only"] = true
	}
	if targetOS == "openwrt" {
		resp["openwrt_pkg_mgr"] = pkgMgr
		resp["artifacts_resolved"] = len(artifacts) == len(products) && pkgMgr != "auto"
		if pkgMgr == "auto" {
			warnings = append(warnings, "请先探测包管理器，确认 opkg 或 apk 后再选包")
		}
	}
	if len(warnings) > 0 {
		resp["warnings"] = warnings
	}
	return resp, false
}

func resolveMCPCTLBaseURL() string {
	if strings.TrimSpace(mcpCTLBaseURLOverride) != "" {
		return strings.TrimRight(strings.TrimSpace(mcpCTLBaseURLOverride), "/")
	}
	if env := strings.TrimSpace(os.Getenv("MYNET_CTL_BASE_URL")); env != "" {
		return strings.TrimRight(env, "/")
	}
	return defaultMCPCTLBaseURL
}

func normalizeRemoteArch(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case s == "amd64" || s == "x86_64" || s == "x64":
		return "amd64"
	case s == "arm64" || s == "aarch64" || strings.HasPrefix(s, "aarch64_"):
		return "arm64"
	case s == "mipsel" || s == "mipsle" || strings.HasPrefix(s, "mipsel_"):
		return "mipsel"
	case s == "mips" || strings.HasPrefix(s, "mips_"):
		return "mips"
	case s == "arm" || s == "armv7" || s == "armv7l" || strings.HasPrefix(s, "arm_"):
		return "arm"
	case s == "386" || s == "i386" || s == "i686":
		return "386"
	default:
		return s
	}
}

func fetchRemoteArtifacts(ctx context.Context, ctlBase string, products []string, targetOS, arch, channel, pkgMgr string) ([]remoteInstallArtifact, []string) {
	hc := mcpCTLHTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: mcpCTLTimeout}
	}

	type slot struct {
		art     remoteInstallArtifact
		ok      bool
		warning string
	}
	slots := make([]slot, len(products))
	var wg sync.WaitGroup
	for idx, rawProd := range products {
		prod := strings.TrimSpace(rawProd)
		if prod == "" {
			continue
		}
		wg.Add(1)
		go func(i int, p string) {
			defer wg.Done()
			// 直接并发拉取 /d/<prod>/manifest.json，省去 /d/apps.json 慢查询并自带一次重试。
			manifestURL := ctlBase + "/d/" + p + "/manifest.json"
			var m ctlProductManifest
			var err error
			for attempt := 0; attempt < 2; attempt++ {
				err = fetchCTLJSON(ctx, hc, manifestURL, &m)
				if err == nil {
					break
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(800 * time.Millisecond):
				}
			}
			if err != nil {
				slots[i].warning = fmt.Sprintf("拉取 %s manifest 失败: %v", p, err)
				return
			}
			if art, ok := pickBestRemoteArtifact(p, &m, targetOS, arch, channel, pkgMgr); ok {
				slots[i].art = art
				slots[i].ok = true
			} else {
				slots[i].warning = fmt.Sprintf("%s 在 %s 渠道下未找到 %s/%s 产物", p, channel, targetOS, arch)
			}
		}(idx, prod)
	}
	wg.Wait()

	var out []remoteInstallArtifact
	var warnings []string
	for _, s := range slots {
		if s.ok {
			out = append(out, s.art)
		}
		if s.warning != "" {
			warnings = append(warnings, s.warning)
		}
	}
	return out, warnings
}

func fetchCTLJSON(ctx context.Context, hc *http.Client, targetURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, mcpCTLMaxBytes))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.Unmarshal(raw, out)
}

func pickBestRemoteArtifact(prod string, m *ctlProductManifest, targetOS, arch, channel, pkgMgr string) (remoteInstallArtifact, bool) {
	if m == nil || len(m.Versions) == 0 {
		return remoteInstallArtifact{}, false
	}
	vers := make([]string, 0, len(m.Versions))
	for v, mv := range m.Versions {
		if mv.Paused {
			continue
		}
		if !releasepolicy.ChannelAllows(channel, mv.Channel) {
			continue
		}
		vers = append(vers, v)
	}
	if len(vers) == 0 {
		return remoteInstallArtifact{}, false
	}

	sort.Slice(vers, func(i, j int) bool {
		return releasepolicy.CompareVersions(vers[i], vers[j]) > 0
	})
	// stable 渠道若 latest_stable 可用则优先排最前
	if channel == "stable" && m.LatestStable != "" {
		for i, v := range vers {
			if v == m.LatestStable && i > 0 {
				copy(vers[1:i+1], vers[0:i])
				vers[0] = v
				break
			}
		}
	}

	// OpenWrt 的 mynet-cli / gnb / luci 必须严格匹配 openwrt（OpenWrt SDK musl 产物），
	// 严禁把 Linux glibc 通用包回退塞进 OpenWrt 路由器；仅纯静态 Go 产物 utc 允许回退 linux。
	tryOS := []string{targetOS}
	if targetOS == "openwrt" && prod == "utc" {
		tryOS = append(tryOS, "linux")
	}

	for _, v := range vers {
		mv := m.Versions[v]
		for _, wantOS := range tryOS {
			for _, a := range mv.Artifacts {
				if strings.ToLower(strings.TrimSpace(a.OS)) != wantOS {
					continue
				}
				if targetOS == "openwrt" && prod != "utc" {
					ipk := strings.HasSuffix(a.File, ".ipk")
					apk := strings.HasSuffix(a.File, ".apk")
					if !(ipk && (pkgMgr == "opkg" || pkgMgr == "auto") || apk && (pkgMgr == "apk" || pkgMgr == "auto")) {
						continue
					}
				}
				aArch := normalizeRemoteArch(a.Arch)
				if aArch != arch && aArch != "all" && aArch != "noarch" {
					continue
				}
				if strings.TrimSpace(a.URL) == "" {
					continue
				}
				sha := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(a.SHA256)), "sha256:")
				if sha == "" && mv.Checksums != nil {
					sha = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(mv.Checksums[a.File])), "sha256:")
				}
				return remoteInstallArtifact{
					Product: prod,
					Version: v,
					OS:      wantOS,
					Arch:    aArch,
					File:    a.File,
					URL:     a.URL,
					SHA256:  sha,
					Signed:  strings.TrimSpace(a.Signature) != "",
				}, true
			}
		}
	}
	return remoteInstallArtifact{}, false
}

func buildRemotePreflight(targetOS, pkgMgr string) []string {
	if targetOS == "openwrt" {
		checks := []string{
			"uname -m && cat /etc/openwrt_release",
			"df -h /overlay /tmp",
		}
		if pkgMgr == "auto" {
			checks = append(checks, "command -v apk >/dev/null && echo apk || echo opkg")
		}
		return checks
	}
	return []string{
		"uname -sm && df -h /opt /tmp",
		"command -v systemctl >/dev/null && echo systemd || echo non-systemd",
	}
}

func buildRemoteSteps(targetOS, action, pkgMgr, gw, channel string) []string {
	gwHint := gw
	if gwHint == "" {
		gwHint = "<GATEWAY_URL>"
	}
	if targetOS == "openwrt" {
		switch action {
		case "upgrade":
			return []string{
				"1. 此处仅为包信息参考，不能替代身份保留与可恢复性预检。先检查 /overlay 剩余空间与当前状态（df -h /overlay && mynet check），避免 Flash 写满导致断网。",
				"2. 23.05/24.10 用 opkg、25.12 用 apk 安装本次返回的最新包，或执行 mynet update --check --channel " + channel + " / mynet update --channel " + channel + "。",
				"3. 重启服务（/etc/init.d/mynetd restart）并执行 mynet check 验证隧道与心跳。",
			}
		case "maintain":
			return []string{
				"1. 只读诊断：mynet check && mynet config parity --json && mynet metrics --json",
				"2. 查看 procd 服务与日志：/etc/init.d/mynetd status && logread -e mynet | tail -n 50",
				"3. 变更配置或重启前先向用户确认，避免中断路由器网络。",
			}
		default:
			mgrStep := "2. 校验 SHA256 后按包管理器（opkg install / apk add --allow-untrusted）安装 mynet-cli / gnb / luci（25.12 走 apk，23.05/24.10 走 opkg，坚持 ucode 零 Lua）。"
			if pkgMgr == "opkg" {
				mgrStep = "2. 校验 SHA256 后通过 opkg install 安装 mynet-cli / gnb / luci（确认 /overlay 空间充足）。"
			} else if pkgMgr == "apk" {
				mgrStep = "2. 校验 SHA256 后通过 apk add 安装 mynet-cli / gnb / luci（OpenWrt 25.12+）。"
			}
			return []string{
				"1. 通过 SSH 跑前置检查（架构、OpenWrt 版本、/overlay 剩余空间）。",
				mgrStep,
				"3. 配置网关（" + gwHint + "）并启动 mynetd（/etc/init.d/mynetd enable && /etc/init.d/mynetd start）。",
				"4. 调本机 MCP 的 node_list / node_create 确定 node_id，再调 node_issue_claim_token 签发 10 分钟一次性 token。",
				"5. 在 OpenWrt 执行 MYNET_HOME=/etc/mynet mynet node claim --token <CLAIM_TOKEN>，随后重启 mynetd 并跑 mynet check 验收。",
			}
		}
	}

	switch action {
	case "upgrade":
		return []string{
			"1. 通过远端原位升级工具在目标机进行 mynet update --guarded preview --channel " + channel + "，只读核实健康、身份和签名，渠道不符立即停止。",
			"2. 目标不支持保护性预检或无法确认恢复能力时停止。用户核实目标和版本并确认后，按预览操作号执行一次（mynet update --guarded apply <计划摘要> --channel " + channel + "）。",
			"3. 已排队不代表成功。重连后用原操作号核对版本、节点 ID、公钥指纹、原存储和服务健康。",
		}
	case "maintain":
		return []string{
			"1. 只读诊断：mynet check && mynet config parity --json && mynet metrics --json",
			"2. 查看服务与日志：systemctl status mynetd --no-pager && journalctl -u mynetd -n 50 --no-pager",
			"3. 修复优先用 mynet apply --active --auto 或 mynet config sync，重启服务前向用户确认。",
		}
	default:
		return []string{
			"1. 通过 SSH 跑前置检查（uname -sm、/opt 与 /tmp 空间、systemd 状态）。",
			"2. 下载 artifacts 中对应包并核对 sha256sum，安装 mynet / mynetd / gnb 到 /opt/mynet。",
			"3. 注册并启动 mynetd 服务：sudo mynet install --gateways " + gwHint + "（确保 mynetd 先跑起来以提供中继）。",
			"4. 调本机 MCP 的 node_list / node_create 确定 node_id，再调 node_issue_claim_token 签发 10 分钟一次性 token。",
			"5. 在目标机执行 sudo MYNET_HOME=/opt/mynet mynet node claim --token <CLAIM_TOKEN>，随后重启 mynetd 并执行 mynet check 验收。",
		}
	}
}
