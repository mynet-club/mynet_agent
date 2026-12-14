package mynet

// 旧 setup 的密钥生成 / gnbKeyType 词表 / confDir 路径助手。
// 落盘面已迁到 setup_v2.go（conf/local · conf/online），不再写 mynet.conf。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mynet-club/mynet_agent/shared/utils"
)

// gnbKeyType 后端的 putKeys 白名单是 gnbkey,ed25519,wireguard,x25519,curve25519
// （NodeController.php:974）。gnb 节点要填 **gnbkey** 而不是 ed25519 ——
// 两套词表的翻译在后端侧 NodeKeyDomainService::algorithmForKeyType()（CPI-37）。
func gnbKeyType(vpnType string) string {
	if vpnType == "gnb" {
		return "gnbkey"
	}
	return "wireguard"
}

// confDir $MYNET_HOME/conf（兼容旧调用：credential / refresh）。
func confDir() string {
	return filepath.Join(utils.GetMyNetHome(), "conf")
}

// cmdStatus / cmdCheck / cmdNodes / cmdPlatform — R2-2 只读面
func cmdStatus(_ []string) int {
	snap, err := readSystemSnapshot()
	if err != nil {
		fmt.Printf("system.json: %v（先 mynet detector）\n", err)
	} else {
		fmt.Printf("os=%s kernel=%s ifaces=%d fp=%s\n",
			snap.OS, snap.Kernel, len(snap.Interfaces), short(snap.Fingerprint))
	}
	m := collectMetricsBrief()
	fmt.Printf("cpu=%.1f%% mem=%dMB load1=%.2f vpn=%d\n",
		m["cpu"], m["mem_used"], m["load1"], m["vpn"])
	// 缺口⑥：状态面带隧道健康 —— tun 在不在、挂没挂 VPN IP（服务 active≠隧道可用）
	home := utils.GetMyNetHome()
	fmt.Println("tun:", currentTunHealth(home).Summary())
	return 0
}

func cmdCheck(_ []string) int {
	fail := 0
	home := utils.GetMyNetHome()

	if _, err := readSystemSnapshot(); err != nil {
		fmt.Println("✗ system.json 缺失 — 先执行 mynet detector")
		fail = 1
	} else {
		fmt.Println("✓ system.json")
	}

	// 检查网关配置
	if gws, src, err := utils.ResolveGateways(); err != nil || len(gws) == 0 {
		fmt.Println("✗ gateways 未配置 — 设置 MYNET_GATEWAYS 或 conf/gateways.json")
		fail = 1
	} else {
		fmt.Printf("✓ gateways (%s): %s\n", src, strings.Join(gws, ", "))
	}

	// 检查节点身份（meta.json 含 back_pub_hex）与私钥权限（0600）
	if ok, msg := checkNodeIdentitySecurity(home); !ok {
		fmt.Println("✗ node_identity:", msg)
		fail = 1
	} else {
		fmt.Println("✓ node_identity:", msg)
	}

	// 检查 gnb 四件套同构建/同批性（R2）
	if gnbPath := findLocalGnbBinary(home); gnbPath != "" {
		if err := utils.CheckGNBSuite(gnbPath); err != nil {
			fmt.Println("✗ gnb_suite:", err)
			fail = 1
		} else {
			fmt.Printf("✓ gnb_suite: %s (%s)\n", gnbPath, utils.GnbSuiteVersion(gnbPath))
		}
	} else {
		fmt.Println("· gnb 未找到（gnb 驱动不可用）")
	}

	// iproute2 仅 Linux 必需；桌面平台路由由 route/netstat 承担，
	// 缺失不算失败（此前 mac/win 上必报「✗ ip 不可用」——平台误判）。
	if goos() == "linux" {
		if !cmdExists("ip") {
			fmt.Println("✗ ip 不可用")
			fail = 1
		} else {
			fmt.Println("✓ ip")
		}
	} else {
		fmt.Println("· ip 跳过（" + goos() + " 平台路由不走 iproute2）")
	}
	if cmdExists("wg") {
		fmt.Println("✓ wg")
	} else {
		fmt.Println("· wg 缺失（wireguard 驱动不可用）")
	}
	if cmdExists("gnb_ctl") ||
		fileExecutable(filepath.Join(home, "bin", "gnb_ctl")) ||
		fileExecutable(filepath.Join(utils.PlatformDefaultPrefix(), "bin", "gnb_ctl")) {
		fmt.Println("✓ gnb_ctl")
	} else {
		fmt.Println("· gnb_ctl 缺失（gnb 驱动不可用）")
	}
	return fail
}

func cmdNodes(rest []string) int {
	return nodeList()
}

func cmdPlatform(_ []string) int {
	fmt.Printf("%s/%s\n", goos(), goarch())
	d := platformDescriptor()
	fmt.Printf("platform:  %s\n", d.Platform)
	fmt.Printf("pkg:       %s\n", d.PkgManager)
	fmt.Printf("service:   %s\n", d.ServiceMgr)
	fmt.Printf("capab:     %s\n", strings.Join(d.Capabilities, ","))
	return 0
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func checkNodeIdentitySecurity(home string) (bool, string) {
	patterns := []string{
		// v2 唯一存放位：conf/<form>/<nodeId>/meta.json（D4-E：密钥与驱动 conf 同居）
		filepath.Join(home, "conf", "*", "*", "meta.json"),
		filepath.Join(home, "conf", "nodes", "*", "meta.json"),
		filepath.Join(home, "conf", "*", "nodes", "*", "meta.json"),
		filepath.Join(home, "conf", "*", "meta.json"),
	}
	metaPath := ""
	for _, pat := range patterns {
		matches, _ := filepath.Glob(pat)
		for _, m := range matches {
			if _, err := os.Stat(m); err == nil {
				metaPath = m
				break
			}
		}
		if metaPath != "" {
			break
		}
	}
	if metaPath == "" {
		return false, "未找到 meta.json（先执行 mynet node claim 或 mynet config keys sync）"
	}
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		return false, fmt.Sprintf("读取 %s 失败: %v", metaPath, err)
	}
	var meta struct {
		NodeID     json.RawMessage `json:"node_id"`
		BackPubHex string          `json:"back_pub_hex"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return false, fmt.Sprintf("解析 %s 失败: %v", metaPath, err)
	}
	nid := strings.Trim(strings.TrimSpace(string(meta.NodeID)), `"`)
	if nid == "" || nid == "0" || nid == "null" {
		return false, fmt.Sprintf("%s 缺少 node_id", metaPath)
	}
	if len(strings.TrimSpace(meta.BackPubHex)) != 64 {
		return false, fmt.Sprintf("%s 缺少有效 back_pub_hex（执行 mynet config keys sync 回填）", metaPath)
	}
	// gnb 密钥位：v2 = security/<nodeID>.private（D4-E）；旧布局 = keys/
	base := filepath.Dir(metaPath)
	var keysDir string
	var entries []os.DirEntry
	for _, d := range []string{filepath.Join(base, "security"), filepath.Join(base, "keys")} {
		if es, err := os.ReadDir(d); err == nil {
			keysDir, entries = d, es
			break
		}
	}
	if keysDir == "" {
		return false, fmt.Sprintf("缺少 security/ 或 keys 目录: %s", base)
	}
	privPath := ""
	for _, e := range entries {
		if !e.IsDir() && (strings.HasSuffix(e.Name(), ".private") || e.Name() == "private.key" || strings.HasSuffix(e.Name(), ".key")) {
			privPath = filepath.Join(keysDir, e.Name())
			break
		}
	}
	if privPath == "" {
		return false, fmt.Sprintf("node_id=%s 缺少私钥文件", nid)
	}
	if goos() != "windows" {
		if fi, err := os.Stat(privPath); err == nil && fi.Mode().Perm()&0o077 != 0 {
			return false, fmt.Sprintf("私钥权限过宽 (%04o): %s（应收敛为 0600）", fi.Mode().Perm(), privPath)
		}
	}
	return true, fmt.Sprintf("node_id=%s, back_pub_hex=ok, key=%s", nid, filepath.Base(privPath))
}

func findLocalGnbBinary(home string) string {
	name := utils.ExeName("gnb")
	candidates := []string{
		filepath.Join(home, "bin", name),
		// D4-E：二进制统一 <prefix>/bin（OpenWrt=/usr/bin，Linux 默认=/opt/mynet/bin）
		filepath.Join(utils.PrefixBinDir(), name),
		filepath.Join(home, "driver", "gnb", "bin", name),
		filepath.Join("/usr/local/bin", name),
		filepath.Join("/usr/bin", name),
		filepath.Join("/usr/sbin", name),
	}
	for _, cand := range candidates {
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
			return cand
		}
	}
	return ""
}
