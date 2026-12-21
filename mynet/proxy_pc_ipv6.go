package mynet

import (
	"fmt"
	"regexp"
	"runtime"
	"strings"
)

// Block IPv6 on external interfaces for the lifetime of the PC session.
// Keep ::1 and the user's adapter addresses, DNS and prefix settings intact.
type pcIPv6Guard struct {
	PFRef string `json:"pf_ref,omitempty"`
}

func applyPCIPv6Guard(g *pcIPv6Guard, enable bool) error {
	return g.apply(runtime.GOOS, enable, func(argv []string, in string) (string, error) { return runProxyFirewall(false, argv, in) })
}

const pcIPv6NFT = `add table ip6 mynet_pc_v6
add chain ip6 mynet_pc_v6 output { type filter hook output priority -200; policy accept; }
flush chain ip6 mynet_pc_v6 output
add rule ip6 mynet_pc_v6 output oifname != "lo" counter drop
add chain ip6 mynet_pc_v6 input { type filter hook input priority -200; policy accept; }
flush chain ip6 mynet_pc_v6 input
add rule ip6 mynet_pc_v6 input iifname != "lo" counter drop
`

const pcIPv6Win = `$ErrorActionPreference='Stop'
if (Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { -not $_.Enabled }) { throw 'Windows Firewall is disabled' }
foreach ($direction in 'Outbound','Inbound') {
 $name='MyNet-PC-Global-IPv6-'+$direction
 $rule=Get-NetFirewallRule -Name $name -PolicyStore ActiveStore -ErrorAction SilentlyContinue
 if (!$rule) {
  New-NetFirewallRule -Name $name -DisplayName $name -Direction $direction -Action Block -RemoteAddress '::/0' -Profile Any -PolicyStore ActiveStore | Out-Null
  $rule=Get-NetFirewallRule -Name $name -PolicyStore ActiveStore
 }
 if ($rule.Enabled -ne 'True' -or $rule.Action -ne 'Block' -or $rule.Direction -ne $direction) {throw 'IPv6 block unavailable'}
}`
const pcIPv6WinClear = `$ErrorActionPreference='Stop'
foreach ($direction in 'Outbound','Inbound') {
 $name='MyNet-PC-Global-IPv6-'+$direction
 if (Get-NetFirewallRule -Name $name -PolicyStore ActiveStore -ErrorAction SilentlyContinue) {
  Remove-NetFirewallRule -Name $name -PolicyStore ActiveStore
 }
}`

var pfReference = regexp.MustCompile(`Token\s*:\s*([0-9]+)`)

func (g *pcIPv6Guard) apply(platform string, enable bool, run proxyFirewallRun) error {
	switch platform {
	case "linux":
		if enable {
			_, err := run([]string{"nft", "-f", "-"}, pcIPv6NFT)
			return err
		}
		out, err := run([]string{"nft", "-f", "-"}, "delete table ip6 mynet_pc_v6\n")
		if proxyFirewallMissing(out, err) {
			return nil
		}
		return err
	case "windows":
		script := pcIPv6Win
		if !enable {
			script = pcIPv6WinClear
		}
		_, err := run([]string{"powershell", "-NoProfile", "-NonInteractive", "-Command", script}, "")
		return err
	case "darwin":
		anchor := []string{"pfctl", "-a", "com.apple/mynet_pc_v6"}
		if !enable {
			if _, err := run(append(anchor, "-F", "rules"), ""); err != nil {
				return err
			}
			if g.PFRef != "" {
				if _, err := run([]string{"pfctl", "-X", g.PFRef}, ""); err != nil {
					return fmt.Errorf("无法释放 MyNet 的 PF 引用")
				}
				g.PFRef = ""
			}
			return nil
		}
		rules, err := run([]string{"pfctl", "-sr"}, "")
		if err != nil || !strings.Contains(rules, `anchor "com.apple/*"`) {
			return fmt.Errorf("系统缺少 PF 子规则入口")
		}
		if g.PFRef == "" {
			out, err := run([]string{"pfctl", "-E"}, "")
			m := pfReference.FindStringSubmatch(out)
			if err != nil || len(m) != 2 {
				return fmt.Errorf("无法获取 PF 引用")
			}
			g.PFRef = m[1]
		}
		if _, err := run(append(anchor, "-f", "-"), "block drop quick on ! lo0 inet6 all\n"); err != nil {
			return err
		}
		info, err := run([]string{"pfctl", "-si"}, "")
		if err != nil || !strings.Contains(info, "Status: Enabled") {
			return fmt.Errorf("PF 未启用")
		}
		return nil
	default:
		return fmt.Errorf("此平台暂不支持全局模式 IPv6 阻断")
	}
}
