package localapi

import (
	"context"
	"fmt"
	"net"
	"path"
	"strings"
	"time"
)

func mcpRemoteExtraToolDefinitions() []mcpToolDef {
	return []mcpToolDef{
		{
			Name:        "remote_set_gateway_dns",
			Description: "通过 SSH 为其他 Linux 或 Windows（需已开启 OpenSSH）主机设置指定 MyNet 节点作为默认网关与 DNS。信息不足返回交互式表单；未传 confirm=true 先执行只读机器检查并返回确认预览；传 confirm=true 后先备份原网络配置再应用。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"transport": map[string]any{
						"type":        "string",
						"enum":        []string{"ssh", "orb"},
						"description": "连接方式：ssh（Linux/Windows）或 orb（本机 OrbStack）",
					},
					"target": map[string]any{
						"type":        "string",
						"description": "目标地址（SSH 格式 user@host 或 OrbStack 虚拟机名）",
					},
					"port": map[string]any{
						"type":        "integer",
						"description": "可选：SSH 端口（默认 22）",
					},
					"local_user": map[string]any{
						"type":        "string",
						"description": "可选：在本机执行 ssh/orb 的非特权用户名",
					},
					"target_os": map[string]any{
						"type":        "string",
						"enum":        []string{"auto", "linux", "windows"},
						"description": "目标操作系统（默认 auto 自动探测）",
					},
					"gateway_ip": map[string]any{
						"type":        "string",
						"description": "要设置为默认网关的 IPv4 地址（通常是我们的旁路网关节点局域网 IP）",
					},
					"dns_ip": map[string]any{
						"type":        "string",
						"description": "可选：要设置的 DNS IPv4 地址（默认与 gateway_ip 相同）",
					},
					"confirm": map[string]any{
						"type":        "boolean",
						"description": "确认执行开关；未传或 false 时仅做只读检查并返回预览",
					},
				},
				"required": []string{},
			},
		},
		{
			Name:        "remote_deploy_openwrt",
			Description: "为远端 OpenWrt 路由器（23.05/24.10 opkg 或 25.12 apk）执行远程安装、认领与上线验收。信息不足返回交互式表单（含已有节点选择）；未传 confirm=true 先执行只读机器检查（架构、版本、/overlay 空间、包管理器）并返回确认预览。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"transport": map[string]any{
						"type":        "string",
						"enum":        []string{"ssh"},
						"description": "连接方式（仅支持 ssh）",
					},
					"target": map[string]any{
						"type":        "string",
						"description": "OpenWrt SSH 地址（如 root@192.168.0.2）",
					},
					"port": map[string]any{
						"type":        "integer",
						"description": "可选：SSH 端口（默认 22）",
					},
					"local_user": map[string]any{
						"type":        "string",
						"description": "可选：在本机执行 ssh 的非特权用户名",
					},
					"channel": map[string]any{
						"type":        "string",
						"enum":        []string{"stable", "beta", "dev"},
						"description": "安装包渠道（省略时跟随本机升级渠道）",
					},
					"pkg_mgr": map[string]any{
						"type":        "string",
						"enum":        []string{"auto", "opkg", "apk"},
						"description": "OpenWrt 包管理器（默认 auto）",
					},
					"node_id": map[string]any{
						"type":        "string",
						"description": "可选：要认领的已有节点 ID（纯数字）",
					},
					"node_name": map[string]any{
						"type":        "string",
						"description": "可选：新建节点名称（3..64 字符）",
					},
					"confirm": map[string]any{
						"type":        "boolean",
						"description": "确认执行开关；未传或 false 时仅做只读检查并返回预览",
					},
				},
				"required": []string{},
			},
		},
	}
}

func (s *Server) executeMCPRemoteExtraTool(name string, args map[string]any) (any, bool, bool) {
	switch name {
	case "remote_set_gateway_dns":
		out, isErr := s.mcpRemoteSetGatewayDNS(args)
		return out, isErr, true
	case "remote_deploy_openwrt":
		out, isErr := s.mcpRemoteDeployOpenWrt(args)
		return out, isErr, true
	default:
		return nil, false, false
	}
}

func (s *Server) probeLinuxPreflight(execFn remoteExecFunc, transport, target string, port int, localUser string) (map[string]string, error) {
	script := `set -eu
echo "OS=$(uname -s)"
echo "ARCH=$(uname -m)"
if [ -f /etc/os-release ]; then
  . /etc/os-release
  echo "DISTRO=${PRETTY_NAME:-unknown}"
fi
echo "INIT=$(command -v systemctl >/dev/null 2>&1 && echo systemd || echo non-systemd)"
echo "DISK_OPT=$(df -h /opt 2>/dev/null | awk 'NR==2{print $4}' || echo unknown)"
echo "DISK_TMP=$(df -h /tmp 2>/dev/null | awk 'NR==2{print $4}' || echo unknown)"
echo "NFT=$(command -v nft >/dev/null 2>&1 && echo yes || echo no)"
echo "IPTABLES=$(command -v iptables >/dev/null 2>&1 && echo yes || echo no)" # GUARD-OK 远端只读探测脚本
echo "DNSMASQ=$(command -v dnsmasq >/dev/null 2>&1 && echo yes || echo no)"
echo "IP_FORWARD=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo 0)"
echo "DEFAULT_GW=$(ip -4 route show default 2>/dev/null | head -n 1 || echo none)"
echo "GW_REACHABLE=$(curl -sS --connect-timeout 3 --max-time 5 -o /dev/null -w '%{http_code}' https://gw.mynet.club/ 2>/dev/null | grep -qv '^000$' && echo ok || echo unreachable)"
echo "GWMN_REACHABLE=$(curl -sS --connect-timeout 3 --max-time 5 -o /dev/null -w '%{http_code}' https://gwmn.dsplat.com/ 2>/dev/null | grep -qv '^000$' && echo ok || echo unreachable)"
echo "EXISTING_MYNET=$([ -x /opt/mynet/bin/mynet ] && /opt/mynet/bin/mynet version 2>/dev/null | head -n 1 || echo none)"
`
	ctx, cancel := context.WithTimeout(context.Background(), remoteDeployProbeTimeout)
	defer cancel()
	out, err := execFn(ctx, transport, target, port, localUser, "", script)
	if err != nil {
		detail := strings.TrimSpace(truncateOutput(out, 400))
		if detail != "" {
			return nil, fmt.Errorf("%w（%s）", err, detail)
		}
		return nil, err
	}
	return parseKeyValueLines(out), nil
}

func (s *Server) mcpRemoteSetGatewayDNS(args map[string]any) (any, bool) {
	transport := strings.ToLower(strings.TrimSpace(anyToString(args["transport"])))
	target := strings.TrimSpace(anyToString(args["target"]))
	targetOS := strings.ToLower(strings.TrimSpace(anyToString(args["target_os"])))
	gatewayIP := strings.TrimSpace(anyToString(args["gateway_ip"]))
	dnsIP := strings.TrimSpace(anyToString(args["dns_ip"]))

	if transport == "" || target == "" || gatewayIP == "" {
		var qs []remoteDeployQuestion
		if transport == "" {
			qs = append(qs, remoteDeployQuestion{
				Field:     "transport",
				Prompt:    "请选择连接目标主机的方式",
				InputType: "select",
				Required:  true,
				Default:   "ssh",
				Options: []remoteDeployOption{
					{Value: "ssh", Label: "SSH（Linux 或已装 OpenSSH 的 Windows）"},
					{Value: "orb", Label: "本机 OrbStack Linux 虚拟机"},
				},
			})
		}
		if target == "" {
			qs = append(qs, remoteDeployQuestion{
				Field:          "target",
				Prompt:         "请输入目标主机地址（如 user@192.168.0.20）",
				InputType:      "text",
				Required:       true,
				ValidationHint: "仅允许字母、数字及 ._@:-（严禁空格、注入字符或密码/私钥）",
			})
		}
		if targetOS == "" {
			qs = append(qs, remoteDeployQuestion{
				Field:     "target_os",
				Prompt:    "请选择目标主机系统类型",
				InputType: "select",
				Required:  false,
				Default:   "auto",
				Options: []remoteDeployOption{
					{Value: "auto", Label: "自动探测（推荐）"},
					{Value: "linux", Label: "Linux"},
					{Value: "windows", Label: "Windows（需已开启 OpenSSH）"},
				},
			})
		}
		if gatewayIP == "" {
			qs = append(qs, remoteDeployQuestion{
				Field:          "gateway_ip",
				Prompt:         "请输入作为默认网关的节点局域网 IPv4 地址",
				InputType:      "text",
				Required:       true,
				ValidationHint: "合法 IPv4 地址，例如 192.168.0.16",
			})
		}
		if dnsIP == "" {
			qs = append(qs, remoteDeployQuestion{
				Field:          "dns_ip",
				Prompt:         "DNS IPv4 地址（留空则默认与网关 IP 相同）",
				InputType:      "text",
				Required:       false,
				ValidationHint: "合法 IPv4 地址，留空则沿用 gateway_ip",
			})
		}
		return map[string]any{
			"needs_input": true,
			"message":     "设置网关与 DNS 需要补充以下信息：",
			"questions":   qs,
		}, false
	}

	if transport != "ssh" && transport != "orb" {
		return map[string]any{"error": "transport 仅支持 ssh 或 orb"}, true
	}
	if !reSafeRemoteTarget.MatchString(target) {
		return map[string]any{"error": "target 格式非法"}, true
	}
	if transport == "ssh" && validateSSHTarget(target) != nil {
		return map[string]any{
			"needs_input": true,
			"message":     "SSH 连接必须明确登录账号与 IP/主机名（例如 arthur@192.168.0.16），请先补充完整后再探测登录。",
			"questions": []remoteDeployQuestion{
				{
					Field:          "target",
					Prompt:         "请输入完整的 SSH 登录账号与 IP/主机名（例如 arthur@192.168.0.16）",
					InputType:      "text",
					Required:       true,
					ValidationHint: "格式：账号@IP 或 账号@主机名（严禁空格、注入字符或密码/私钥）",
				},
			},
		}, false
	}
	if targetOS == "" {
		targetOS = "auto"
	}
	if targetOS != "auto" && targetOS != "linux" && targetOS != "windows" {
		return map[string]any{"error": "target_os 仅支持 auto、linux 或 windows"}, true
	}
	if ip := net.ParseIP(gatewayIP); ip == nil || ip.To4() == nil {
		return map[string]any{"error": "gateway_ip 必须是合法 IPv4 地址"}, true
	}
	if dnsIP == "" {
		dnsIP = gatewayIP
	}
	if ip := net.ParseIP(dnsIP); ip == nil || ip.To4() == nil {
		return map[string]any{"error": "dns_ip 必须是合法 IPv4 地址"}, true
	}
	port := parsePortArg(args["port"])
	if port < 1 || port > 65535 {
		return map[string]any{"error": "port 必须在 1..65535 之间"}, true
	}
	localUser, err := resolveLocalExecUser(anyToString(args["local_user"]))
	if err != nil {
		return map[string]any{"error": err.Error()}, true
	}

	execFn := runRemoteShell
	if mcpRemoteExecOverride != nil {
		execFn = mcpRemoteExecOverride
	}

	confirm, _ := args["confirm"].(bool)
	if !confirm {
		var preflight map[string]string
		var probeWarn string
		if targetOS == "windows" {
			pf, perr := execWindowsPowerShell(execFn, transport, target, port, localUser, buildWindowsGatewayProbePS())
			if perr != nil {
				probeWarn = "只读探测失败: " + perr.Error()
			} else {
				preflight = parseKeyValueLines(pf)
			}
		} else {
			pf, perr := s.probeLinuxPreflight(execFn, transport, target, port, localUser)
			if perr != nil {
				probeWarn = "只读探测失败（如为 Windows 主机请指定 target_os=windows）: " + perr.Error()
			} else {
				preflight = pf
			}
		}
		resp := map[string]any{
			"dry_run":    true,
			"transport":  transport,
			"target":     target,
			"local_user": localUser,
			"target_os":  targetOS,
			"gateway_ip": gatewayIP,
			"dns_ip":     dnsIP,
		}
		if probeWarn != "" {
			resp["preflight_ok"] = false
			resp["preflight_warning"] = probeWarn
			resp["message"] = "只读机器检查未通过，请先按快捷命令在终端配置 SSH 密钥免密登录，配置完成后再重试（当前不可确认执行）。"
			if transport == "ssh" {
				resp["ssh_setup_guide"] = buildSSHKeySetupGuide(target, port, false, fmt.Errorf("%s", probeWarn))
			}
		} else {
			resp["preflight_ok"] = true
			if len(preflight) > 0 {
				resp["preflight"] = preflight
			}
			resp["message"] = "只读检查已完成，请核对目标主机现状后点击「确认执行」以修改默认网关与 DNS（修改前会自动备份原配置）。"
		}
		return resp, false
	}

	// 执行修改（Linux / Windows）
	if targetOS == "auto" {
		if pf, perr := s.probeLinuxPreflight(execFn, transport, target, port, localUser); perr == nil && strings.EqualFold(pf["os"], "linux") {
			targetOS = "linux"
		} else {
			targetOS = "windows"
		}
	}

	if targetOS == "linux" {
		script := buildLinuxSetGatewayDNSScript(gatewayIP, dnsIP)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		out, err := execFn(ctx, transport, target, port, localUser, "", script)
		cancel()
		if err != nil {
			return map[string]any{"error": "Linux 设置网关/DNS 失败: " + err.Error(), "output": truncateOutput(out, 1500)}, true
		}
		return map[string]any{
			"success":    true,
			"target":     target,
			"target_os":  "linux",
			"gateway_ip": gatewayIP,
			"dns_ip":     dnsIP,
			"result":     parseKeyValueLines(out),
		}, false
	}

	// Windows (OpenSSH PowerShell)
	ps := buildWindowsSetGatewayDNSPS(gatewayIP, dnsIP)
	out, err := execWindowsPowerShell(execFn, transport, target, port, localUser, ps)
	if err != nil {
		return map[string]any{"error": "Windows 设置网关/DNS 失败: " + err.Error(), "output": truncateOutput(out, 1500)}, true
	}
	return map[string]any{
		"success":    true,
		"target":     target,
		"target_os":  "windows",
		"gateway_ip": gatewayIP,
		"dns_ip":     dnsIP,
		"result":     parseKeyValueLines(out),
	}, false
}

func buildLinuxSetGatewayDNSScript(gatewayIP, dnsIP string) string {
	return fmt.Sprintf(`set -eu
IFACE=$(ip -4 route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
OLD_GW=$(ip -4 route show default | awk '{for(i=1;i<=NF;i++) if($i=="via"){print $(i+1); exit}}')
test -n "$IFACE"
BACKUP="/etc/mynet-gw-backup.json"
if [ ! -f "$BACKUP" ]; then
  printf '{"iface":"%%s","old_gw":"%%s","ts":"%%s"}\n' "$IFACE" "$OLD_GW" "$(date -u +%%Y-%%m-%%dT%%H:%%M:%%SZ)" > "$BACKUP"
  [ -f /etc/resolv.conf ] && cp -a /etc/resolv.conf /etc/mynet-resolv.conf.bak || true
fi
if command -v nmcli >/dev/null 2>&1; then
  CON=$(nmcli -t -f NAME,DEVICE con show --active | awk -F: -v d="$IFACE" '$2==d{print $1; exit}')
  if [ -n "$CON" ]; then
    nmcli con mod "$CON" ipv4.gateway %s ipv4.dns %s ipv4.ignore-auto-dns yes
    nmcli con up "$CON"
  else
    ip route replace default via %s dev "$IFACE" # GUARD-OK 远端主机网关配置脚本，不写本机路由
    printf 'nameserver %s\n' > /etc/resolv.conf
  fi
else
  ip route replace default via %s dev "$IFACE" # GUARD-OK 远端主机网关配置脚本，不写本机路由
  printf 'nameserver %s\n' > /etc/resolv.conf
fi
echo "IFACE=$IFACE"
echo "NEW_GW=$(ip -4 route show default | head -n 1)"
echo "DNS=%s"
echo "BACKUP=$BACKUP"
`, shellSingleQuote(gatewayIP), shellSingleQuote(dnsIP), gatewayIP, dnsIP, gatewayIP, dnsIP, dnsIP)
}

func buildWindowsGatewayProbePS() string {
	return `$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1; $a = Get-NetAdapter -InterfaceIndex $r.InterfaceIndex; $d = (Get-DnsClientServerAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4).ServerAddresses -join ','; Write-Output ('OS=windows'); Write-Output ('IFACE=' + $a.Name); Write-Output ('DEFAULT_GW=' + $r.NextHop); Write-Output ('DNS=' + $d)`
}

func buildWindowsSetGatewayDNSPS(gatewayIP, dnsIP string) string {
	return fmt.Sprintf(`$ErrorActionPreference='Stop'
$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1
$idx = $r.InterfaceIndex
$a = Get-NetAdapter -InterfaceIndex $idx
$bak = "$env:ProgramData\mynet-gw-backup.json"
if (!(Test-Path $bak)) {
  $oldDns = (Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4).ServerAddresses
  @{ iface = $a.Name; ifIndex = $idx; old_gw = $r.NextHop; old_dns = $oldDns } | ConvertTo-Json | Set-Content -Path $bak -Encoding UTF8
}
Remove-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0' -Confirm:$false -ErrorAction SilentlyContinue
New-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0' -NextHop '%s' | Out-Null
Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses '%s'
Write-Output ('IFACE=' + $a.Name)
Write-Output ('NEW_GW=%s')
Write-Output ('DNS=%s')
Write-Output ('BACKUP=' + $bak)
`, gatewayIP, dnsIP, gatewayIP, dnsIP)
}

func execWindowsPowerShell(execFn remoteExecFunc, transport, target string, port int, localUser string, ps string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	_ = transport
	return execFn(ctx, "ssh-win", target, port, localUser, "", ps)
}

// Require a complete native package set before offering confirmation or transferring files.
const openWrtManagerProbe = `if command -v apk >/dev/null 2>&1; then echo apk; elif command -v opkg >/dev/null 2>&1; then echo opkg; else echo unknown; fi`
const openWrtGNBProbe = `for b in gnb gnb_ctl gnb_es gnb_crypto; do [ -x "/etc/mynet/driver/gnb/bin/$b" ] || { echo missing; exit 0; }; done; echo installed` // GUARD-OK 远端 OpenWrt 文件路径，并非 Go driver 包导入

func openWrtPackages(arch, requested, detected, channel string, hasGNB bool) ([]remoteInstallArtifact, []string, error) {
	if arch == "" || (detected != "opkg" && detected != "apk") {
		return nil, nil, fmt.Errorf("无法确认 OpenWrt 架构或包管理器")
	}
	if requested != "auto" && requested != detected {
		return nil, nil, fmt.Errorf("指定的 %s 与设备实际使用的 %s 不一致", requested, detected)
	}
	products := []string{"mynet-cli", "luci"}
	if !hasGNB {
		products = append([]string{"gnb"}, products...)
	}
	arts, warnings := fetchRemoteArtifacts(context.Background(), resolveMCPCTLBaseURL(), products, "openwrt", arch, channel, detected)
	if len(arts) != len(products) {
		return nil, warnings, fmt.Errorf("OpenWrt/%s（%s，%s）安装包不完整：%s", arch, channel, detected, strings.Join(warnings, "；"))
	}
	for _, a := range arts {
		if !reSafeHex64.MatchString(a.SHA256) {
			return nil, warnings, fmt.Errorf("产物缺少合法 SHA256: %s", a.File)
		}
	}
	return arts, warnings, nil
}

func (s *Server) mcpRemoteDeployOpenWrt(args map[string]any) (any, bool) {
	transport := strings.ToLower(strings.TrimSpace(anyToString(args["transport"])))
	target := strings.TrimSpace(anyToString(args["target"]))
	nodeID := strings.TrimSpace(anyToString(args["node_id"]))
	nodeName := strings.TrimSpace(anyToString(args["node_name"]))

	pkgMgr := strings.ToLower(strings.TrimSpace(anyToString(args["pkg_mgr"])))
	channel, err := s.remoteInstallChannel(args["channel"])
	if err != nil {
		return map[string]any{"error": err.Error()}, true
	}
	hasChannel := strings.TrimSpace(anyToString(args["channel"])) != ""
	_, hasPkgMgr := args["pkg_mgr"]

	if transport == "" || target == "" || (nodeID == "" && nodeName == "") {
		var qs []remoteDeployQuestion
		if transport == "" {
			qs = append(qs, remoteDeployQuestion{
				Field:     "transport",
				Prompt:    "请选择连接 OpenWrt 路由器的方式",
				InputType: "select",
				Required:  true,
				Default:   "ssh",
				Options:   []remoteDeployOption{{Value: "ssh", Label: "SSH（如 root@192.168.0.2）"}},
			})
		}
		if target == "" {
			qs = append(qs, remoteDeployQuestion{
				Field:          "target",
				Prompt:         "请输入 OpenWrt SSH 地址（如 root@192.168.0.2）",
				InputType:      "text",
				Required:       true,
				ValidationHint: "仅允许字母、数字及 ._@:-（严禁密码或私钥）",
			})
		}
		if !hasChannel {
			qs = append(qs, remoteChannelQuestion(channel))
		}
		if !hasPkgMgr {
			qs = append(qs, remoteDeployQuestion{
				Field:     "pkg_mgr",
				Prompt:    "请选择 OpenWrt 包管理器",
				InputType: "select",
				Required:  false,
				Default:   "auto",
				Options: []remoteDeployOption{
					{Value: "auto", Label: "自动探测（推荐）"},
					{Value: "opkg", Label: "opkg（OpenWrt 23.05 / 24.10）"},
					{Value: "apk", Label: "apk（OpenWrt 25.12+）"},
				},
			})
		}
		if nodeID == "" && nodeName == "" {
			existingNodes := s.listExistingNodeOptions()
			if len(existingNodes) > 0 {
				opts := append([]remoteDeployOption{{Value: "", Label: "新建节点（自动创建并认领）"}}, existingNodes...)
				qs = append(qs, remoteDeployQuestion{
					Field:     "node_id",
					Prompt:    "请选择要认领的已有节点（或选「新建节点」）",
					InputType: "select",
					Required:  false,
					Default:   "",
					Options:   opts,
				})
			}
			qs = append(qs, remoteDeployQuestion{
				Field:          "node_name",
				Prompt:         "新建节点名称（若上方已选已有节点可留空）",
				InputType:      "text",
				Required:       len(existingNodes) == 0,
				ValidationHint: "3..64 位，仅允许中文、字母、数字及 ._-",
			})
		}
		return map[string]any{
			"needs_input": true,
			"message":     "OpenWrt 远程安装参数不完整，请按下方选项补充：",
			"questions":   qs,
		}, false
	}

	if transport != "ssh" {
		return map[string]any{"error": "OpenWrt 安装仅支持 ssh"}, true
	}
	if !reSafeRemoteTarget.MatchString(target) {
		return map[string]any{"error": "target 格式非法"}, true
	}
	if validateSSHTarget(target) != nil {
		return map[string]any{
			"needs_input": true,
			"message":     "OpenWrt SSH 连接必须明确登录账号与 IP（例如 root@192.168.0.1），请先补充完整后再探测登录。",
			"questions": []remoteDeployQuestion{
				{
					Field:          "target",
					Prompt:         "请输入 OpenWrt 路由器的 SSH 登录账号与 IP（例如 root@192.168.0.1）",
					InputType:      "text",
					Required:       true,
					ValidationHint: "格式：账号@IP，通常为 root@路由器IP（严禁密码/私钥）",
				},
			},
		}, false
	}

	if pkgMgr == "" {
		pkgMgr = "auto"
	}
	if pkgMgr != "auto" && pkgMgr != "opkg" && pkgMgr != "apk" {
		return map[string]any{"error": "pkg_mgr 仅支持 auto、opkg 或 apk"}, true
	}
	if nodeID != "" && !reSafeNodeID.MatchString(nodeID) {
		return map[string]any{"error": "node_id 必须为纯数字"}, true
	}
	if nodeID == "" {
		if nerr := validateNodeName(nodeName); nerr != nil {
			return map[string]any{"error": nerr.Error()}, true
		}
	}
	port := parsePortArg(args["port"])
	if port < 1 || port > 65535 {
		return map[string]any{"error": "port 必须在 1..65535 之间"}, true
	}
	localUser, err := resolveLocalExecUser(anyToString(args["local_user"]))
	if err != nil {
		return map[string]any{"error": err.Error()}, true
	}

	execFn := runRemoteShell
	if mcpRemoteExecOverride != nil {
		execFn = mcpRemoteExecOverride
	}

	confirm, _ := args["confirm"].(bool)
	if !confirm {
		probeScript := `set -eu
echo "ARCH=$(uname -m)"
if [ -f /etc/openwrt_release ]; then . /etc/openwrt_release; echo "RELEASE=${DISTRIB_DESCRIPTION:-unknown}"; fi
echo "OVERLAY_FREE=$(df -h /overlay 2>/dev/null | awk 'NR==2{print $4}' || echo unknown)"
echo "TMP_FREE=$(df -h /tmp 2>/dev/null | awk 'NR==2{print $4}' || echo unknown)"
echo "PKG_MGR=$(` + openWrtManagerProbe + `)"
echo "GNB=$(` + openWrtGNBProbe + `)"
echo "EXISTING_MYNET=$([ -x /usr/sbin/mynet ] && /usr/sbin/mynet version 2>/dev/null | head -n 1 || echo none)"
`
		ctx, cancel := context.WithTimeout(context.Background(), remoteDeployProbeTimeout)
		pfOut, perr := execFn(ctx, "ssh", target, port, localUser, "", probeScript)
		cancel()
		resp := map[string]any{
			"dry_run":    true,
			"transport":  "ssh",
			"target":     target,
			"local_user": localUser,
			"channel":    channel,
			"pkg_mgr":    pkgMgr,
			"node_id":    nodeID,
			"node_name":  nodeName,
		}
		if perr != nil {
			detail := strings.TrimSpace(truncateOutput(pfOut, 400))
			if detail != "" {
				resp["preflight_warning"] = fmt.Sprintf("只读探测失败: %v（%s）", perr, detail)
			} else {
				resp["preflight_warning"] = "只读探测失败: " + perr.Error()
			}
			resp["preflight_ok"] = false
			resp["message"] = "OpenWrt 只读机器检查未通过，请先按快捷命令在终端配置 SSH 密钥免密登录，配置完成后再重试（当前不可确认执行）。"
			resp["ssh_setup_guide"] = buildSSHKeySetupGuide(target, port, true, perr)
		} else {
			resp["preflight_ok"] = true
			resp["message"] = "OpenWrt 只读检查已完成，请核对设备信息后点击「确认执行」开始安装与认领。"
			pf := parseKeyValueLines(pfOut)
			resp["preflight"] = pf
			arts, warnings, packageErr := openWrtPackages(normalizeRemoteArch(pf["arch"]), pkgMgr, pf["pkg_mgr"], channel, pf["gnb"] == "installed")
			resp["pkg_mgr"] = pf["pkg_mgr"]
			resp["artifacts"] = arts
			if packageErr != nil {
				resp["preflight_ok"] = false
				resp["warnings"] = warnings
				resp["preflight_warning"] = packageErr.Error()
				resp["message"] = packageErr.Error()
			}
		}
		return resp, false
	}

	// 执行安装
	probeCtx, cancelProbe := context.WithTimeout(context.Background(), remoteDeployProbeTimeout)
	pfOut, err := execFn(probeCtx, "ssh", target, port, localUser, "", `uname -m && (`+openWrtManagerProbe+`) && (`+openWrtGNBProbe+`)`)
	cancelProbe()
	if err != nil {
		return map[string]any{"error": "OpenWrt 前置探测失败: " + err.Error()}, true
	}
	lines := nonEmptyLines(pfOut)
	if len(lines) < 2 {
		return map[string]any{"error": "无法解析 OpenWrt 架构与包管理器"}, true
	}
	arch := normalizeRemoteArch(lines[0])
	arts, warnings, packageErr := openWrtPackages(arch, pkgMgr, lines[1], channel, len(lines) > 2 && lines[2] == "installed")
	if packageErr != nil {
		return map[string]any{"error": packageErr.Error(), "warnings": warnings}, true
	}
	pkgMgr = lines[1]

	pushFn := pushRemoteFile
	if mcpRemotePushOverride != nil {
		pushFn = mcpRemotePushOverride
	}

	var b strings.Builder
	b.WriteString("set -eu\nmkdir -p /tmp/mynet-owrt-install\ncd /tmp/mynet-owrt-install\n")
	for _, a := range arts {
		dlCtx, cancelDL := context.WithTimeout(context.Background(), remoteDeployDownloadTimeout)
		pkgBytes, dlErr := downloadAndVerifyArtifact(dlCtx, a)
		cancelDL()
		if dlErr != nil {
			return map[string]any{"error": fmt.Sprintf("本机下载或校验 OpenWrt 产物 %s 失败: %v", a.File, dlErr)}, true
		}
		baseFile := path.Base(a.File)
		remotePath := path.Join("/tmp/mynet-owrt-install", baseFile)
		pushCtx, cancelPush := context.WithTimeout(context.Background(), remoteDeployCmdTimeout)
		pushOut, pushErr := pushFn(pushCtx, "ssh", target, port, localUser, pkgBytes, remotePath)
		cancelPush()
		if pushErr != nil {
			return map[string]any{"error": fmt.Sprintf("推送 OpenWrt 产物 %s 到路由器失败: %v", baseFile, pushErr), "output": truncateOutput(pushOut, 1024)}, true
		}
		fmt.Fprintf(&b, "echo '%s  %s' | sha256sum -c -\n", a.SHA256, baseFile)
		if pkgMgr == "apk" {
			fmt.Fprintf(&b, "apk add --allow-untrusted %s\n", shellSingleQuote(baseFile))
		} else {
			fmt.Fprintf(&b, "opkg install %s\n", shellSingleQuote(baseFile))
		}
	}
	b.WriteString("/etc/init.d/mynetd enable && /etc/init.d/mynetd start\n")

	instCtx, cancelInst := context.WithTimeout(context.Background(), remoteDeployCmdTimeout)
	instOut, err := execFn(instCtx, "ssh", target, port, localUser, "", b.String())
	cancelInst()
	if err != nil {
		return map[string]any{"error": "OpenWrt 安装包安装失败: " + err.Error(), "output": truncateOutput(instOut, 2000)}, true
	}

	if nodeID == "" {
		created, isErr := s.mcpNodeCreate(map[string]any{
			"node_name":   nodeName,
			"vpn_type":    "gnb",
			"description": "deployed via remote_deploy_openwrt",
		})
		if isErr {
			return map[string]any{"error": "创建节点失败", "detail": created}, true
		}
		if m, ok := created.(map[string]any); ok {
			nodeID = strings.TrimSpace(anyToString(m["node_id"]))
		}
	}
	issued, isErr := s.mcpNodeIssueClaimToken(map[string]any{"node_id": nodeID})
	if isErr {
		return map[string]any{"error": "签发认领 token 失败", "detail": issued}, true
	}
	claimToken := ""
	if m, ok := issued.(map[string]any); ok {
		claimToken = strings.TrimSpace(anyToString(m["claim_token"]))
		if claimToken == "" {
			claimToken = strings.TrimSpace(anyToString(m["token"]))
		}
	}
	if !reSafeHex64.MatchString(claimToken) {
		return map[string]any{"error": "签发认领 token 格式异常"}, true
	}
	claimScript := `set -eu
IFS= read -r CLAIM_TOK
test -n "$CLAIM_TOK"
MYNET_HOME=/etc/mynet mynet node claim --token "$CLAIM_TOK"
unset CLAIM_TOK
/etc/init.d/mynetd restart
sleep 2
MYNET_HOME=/etc/mynet mynet check || true
`
	claimCtx, cancelClaim := context.WithTimeout(context.Background(), remoteDeployCmdTimeout)
	claimOut, err := execFn(claimCtx, "ssh", target, port, localUser, claimToken+"\n", claimScript)
	cancelClaim()
	if err != nil {
		return map[string]any{"error": "OpenWrt 节点认领失败: " + err.Error(), "output": sanitizeTokenFromOutput(truncateOutput(claimOut, 2000), claimToken)}, true
	}

	return map[string]any{
		"success":   true,
		"target":    target,
		"arch":      arch,
		"pkg_mgr":   pkgMgr,
		"channel":   channel,
		"node_id":   nodeID,
		"node_name": nodeName,
		"artifacts": arts,
	}, false
}

func parsePortArg(raw any) int {
	if raw == nil {
		return 22
	}
	switch v := raw.(type) {
	case float64:
		return int(v)
	case int:
		return v
	default:
		return 22
	}
}
