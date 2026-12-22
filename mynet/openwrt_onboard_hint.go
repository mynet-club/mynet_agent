package mynet

import (
	"fmt"
	"io"
	"os/exec"
	"strings"
)

// OpenWrt 的后续配置走浏览器：LuCI 的 MyNet 设置向导（menu.d: admin/services/mynet/wizard）。
// 这个文件不按平台拆分 —— 通用 Linux 构建里也能用它打印指引（只有 OpenWrt 才会调）。
const openwrtWizardPath = "/cgi-bin/luci/admin/services/mynet/wizard"

func openwrtWizardURL(lanIP string) string {
	ip := strings.TrimSpace(lanIP)
	if ip == "" {
		ip = "<路由器IP>"
	}
	return "http://" + ip + openwrtWizardPath
}

// openwrtLanIP 取路由器 LAN 地址：先 uci（OpenWrt 权威），退到 ip route 的源地址。
func openwrtLanIP() string {
	if out, err := exec.Command("uci", "-q", "get", "network.lan.ipaddr").Output(); err == nil {
		for _, f := range strings.Fields(string(out)) {
			f = strings.Trim(strings.TrimSpace(f), `"'`)
			if f != "" {
				return f
			}
		}
	}
	if out, err := exec.Command("ip", "-4", "route", "get", "1.1.1.1").Output(); err == nil {
		fields := strings.Fields(string(out))
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "src" {
				return fields[i+1]
			}
		}
	}
	return ""
}

// printOpenWrtBrowserGuide 打印「在浏览器里完成创建/绑定的后续配置」指引。
// 安装完成后（mynet install）、以及误在 OpenWrt 上跑 mynet onboard 时都调它。
func printOpenWrtBrowserGuide(w io.Writer, lanIP string) {
	fmt.Fprintln(w, "\n下一步：用浏览器完成 MyNet 配置（不是在终端里输入账号密码）")
	fmt.Fprintf(w, "  1) 打开 MyNet 设置向导：%s\n", openwrtWizardURL(lanIP))
	fmt.Fprintln(w, "  2) 先用路由器管理员密码登录 LuCI")
	fmt.Fprintln(w, "  3) 在向导里用 MyNet 账号（email + 密码）登录，选择已有节点绑定，或创建新节点")
	fmt.Fprintln(w, "  4) 点击「一键连接」下载配置并启动隧道")
}
