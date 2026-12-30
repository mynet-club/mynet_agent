package driver

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// gnbCtlStatusArgs 返回读取状态所需的完整参数。
//
// ⚠️ 三个 flag 缺一不可，而且**不能只看退出码**：
//   - 缺 `-b <conf>/gnb.map`：gnb_ctl 只打印 usage 就 **exit 0**（实测），
//     于是「可用」恒为真，而 GetAllPeers 会把那段 usage 文本当状态解析出 0 个 peer
//   - 缺 `-c`：只输出头部（conf_dir / node_num / wan*_port），**没有任何 node 段**
//   - map 是 0600 root:root（gnb 以 root 跑）：非 root 读到
//     `open ctl block error`，而 gnb_ctl **仍然 exit 0**
//
// 所以这里用「输出里必须有 node_num[ 这一行」作为真的读到了状态的判据 ——
// 它是 gnb_ctl_dump_status 的头部字段（gnb_ctl_dump.c），usage 与错误信息里都没有。
func (d *GNBDriver) gnbCtlStatusArgs() []string {
	return []string{"-b", d.ConfDir + "/gnb.map", "-c", "-s"}
}

func (d *GNBDriver) ctlStatus() (string, error) {
	out, err := d.Exec(d.gnbCtlBinary(), d.gnbCtlStatusArgs()...)
	if err != nil {
		return "", fmt.Errorf("gnb_ctl %v: %w", d.gnbCtlStatusArgs(), err)
	}
	s := string(out)
	if !strings.Contains(s, "node_num[") {
		return "", fmt.Errorf("gnb_ctl 没有返回状态（退出码 0 但输出不含 node_num[）：%s",
			firstLine(strings.TrimSpace(s)))
	}

	return s, nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i] + "…"
	}
	if len(s) > 80 {
		return s[:80] + "…"
	}

	return s
}

// gnbCtlBinary 解析 gnb_ctl 可执行文件。空则 resolveGNBCtlBinary。
func (d *GNBDriver) gnbCtlBinary() string {
	if utils.OpenWrtGNBSuiteDir() != "" {
		return filepath.Join(filepath.Dir(d.gnbBinary()), utils.ExeName("gnb_ctl"))
	}
	return resolveGNBCtlBinary()
}

// resolveGNBCtlBinary 与 resolveGNBBinary 同一优先级：<prefix>/bin 先于 PATH。
//
// ⚠️ 不要一上来就 LookPath —— 系统 PATH 里可能是旧 gnb_ctl。旧 ctl 读不懂
// 新 gnb 的 gnb.map（node_num 恒 0、peer 表空），出口探测与节点链路会把
// 一切判成不可达，而数据面其实通着（2026-11-18 实机：PATH 命中旧构建，
// ping 10.182.236.180 正常，GUI 加速页却报「节点不可达」）。
func resolveGNBCtlBinary() string {
	name := utils.ExeName("gnb_ctl")
	if dir := utils.OpenWrtGNBSuiteDir(); dir != "" {
		return filepath.Join(dir, name)
	}
	home := utils.GetMyNetHome()
	cands := []string{
		filepath.Join(utils.PrefixBinDir(), name),
		filepath.Join(home, "driver", "gnb", "bin", name),
		"/opt/mynet/bin/" + name,
		"/usr/local/opt/mynet/bin/" + name,
	}
	for _, p := range cands {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return name // 交给 Exec 去失败（错误信息里带名字）
}

// parseGNBStatus 解析 `gnb_ctl -s` 的输出。
//
// 格式取自上游源码 `mynet_gnb/src/src/ctl/gnb_ctl_dump.c:38-180`
// （`gnb_ctl_dump_status`）—— 不是猜的：
//
//	conf->conf_dir[/etc/gnb/conf]
//	node_num[2]
//	wan6_port[7676]
//	wan4_port[7676]
//
//	====================
//	node 1000000000000001
//	addr4_ping_latency_usec 1234
//	tun_ipv6 2001:db8::1
//	tun_ipv4 10.1.0.1
//	in  4096 (4.000K bytes)
//	out 2048 (2.000K bytes)
//	public_key <hex>
//	ipv6 Direct Point to Point
//	ipv4 InDirect
//	ping_ts_sec:1699999999(2026-09-24 10:00:00)
//	detect_count 5
//	available_address6:
//	address ...
//
// **peer 的边界是 `node <uuid>` 行**；`====` 只是分隔符，而头部的
// conf_dir / node_num / wan*_port 不属于任何 peer。
//
// 直连判据用 `Direct Point to Point`（源码 gnb_ctl_dump.c:121-135：仅当对应地址族 PONG 位置位才输出）；
// `InDirect` 仅表示该地址族尚未置位 PONG（未确认直连），不等于已确认中继，单独出现时记为 offline；
// `Local node` 是本机自己。
//
// ⚠️ 早先的实现把**每一行**都当成一个 peer（只按含不含 "PONG" 判状态），于是
// 两个节点的输出会报出五十多个 peer —— 头部行、分隔行、每个字段行全被算进去。
// 而它的测试夹具是 `"peer 1 PONG\npeer 2 down\n"`，那**不是 gnb_ctl 的输出格式**。
// 解析器和测试一起错，所以一直没暴露。夹具现已换成按上游源码逐行推导的真实形状。
func parseGNBStatus(out string) []*domain.VPNPeer {
	var peers []*domain.VPNPeer
	var cur *domain.VPNPeer
	now := time.Now().Unix()
	var rxFields bool
	var relay, sent int64

	flush := func() {
		if cur != nil {
			if !cur.IsLocal {
				resolveGNBLink(cur, now, relay, rxFields, sent)
			}
			rxFields, relay, sent = false, 0, 0
			peers = append(peers, cur)
			cur = nil
		}
	}

	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "====") {
			continue
		}

		if strings.HasPrefix(line, "node ") {
			flush()
			cur = &domain.VPNPeer{ConnectionStatus: "offline"}
			if n, err := strconv.ParseInt(strings.TrimSpace(line[len("node "):]), 10, 64); err == nil {
				cur.PeerID = n
				cur.NodeID = n
			}
			continue
		}
		if cur == nil {
			continue // 头部行（conf_dir / node_num / wan*_port）不属于任何 peer
		}

		switch {
		case strings.HasPrefix(line, "tun_ipv4 "):
			cur.VirtualIP = afterKey(line)
		case strings.HasPrefix(line, "tun_ipv6 "):
			cur.VirtualIP6 = afterKey(line)
		case strings.HasPrefix(line, "ipv6 Local node"), strings.HasPrefix(line, "ipv4 Local node"):
			cur.IsLocal = true
		case strings.HasPrefix(line, "ipv6 Direct Point to Point"):
			markDirect(cur, "direct_ipv6")
		case strings.HasPrefix(line, "ipv4 Direct Point to Point"):
			markDirect(cur, "direct_ipv4")
		case strings.HasPrefix(line, "in "), strings.HasPrefix(line, "in  "):
			cur.RxBytes = firstUint(afterKey(line))
		case strings.HasPrefix(line, "out "):
			cur.TxBytes = firstUint(afterKey(line))
		case strings.HasPrefix(line, "addr4_ping_latency_usec"):
			// 源码里这行出现两次（:92 空格分隔、:140 冒号分隔），值相同，取第一个
			if cur.LatencyMs == 0 {
				cur.LatencyMs = float64(firstUint(afterKey(line))) / 1000
			}
		case line == "proxy_stale:1":
			cur.ProxyStale = true
		case line == "proxy_recovering:1":
			cur.ProxyRecovering = true
		case line == "proxy_ingress:open" || line == "proxy_ingress:closed":
			open := line == "proxy_ingress:open"
			cur.ProxyIngressOpen = &open
		case strings.HasPrefix(line, "ping_ts_sec:"):
			sent = int64(firstUint(afterKey(line)))
		case strings.HasPrefix(line, "addr4_update_ts_sec:"):
			rxFields = true
			cur.Addr4UpdateTsSec = int64(firstUint(afterKey(line)))
		case strings.HasPrefix(line, "addr6_update_ts_sec:"):
			rxFields = true
			cur.Addr6UpdateTsSec = int64(firstUint(afterKey(line)))
		case strings.HasPrefix(line, "relay_rx_ts_sec:"):
			rxFields = true
			relay = int64(firstUint(afterKey(line)))
		}
	}
	flush()
	return peers
}

// afterKey 剥掉「key」部分，返回其后的内容。同时吃得下源码里的两种分隔：
// "tun_ipv4 10.1.0.1"（空格）与 "addr4_ping_latency_usec:1500"（冒号）。
//
// ⚠️ 必须先剥 key 再找数字 —— `addr4_ping_latency_usec` 这个**键名里就带 4**，
// 直接对整行找第一段数字会拿到 4 而不是 1500（这个 bug 是测试抓出来的）。
func afterKey(line string) string {
	if i := strings.IndexAny(line, " \t:"); i >= 0 {
		return strings.TrimSpace(line[i+1:])
	}
	return ""
}

// firstUint 取字符串里第一段连续数字。
// 配合 afterKey 吃得下 "4096 (4.000K bytes)" 和 "1699999999(2026-...)" 这两种形状。
func firstUint(s string) uint64 {
	i := 0
	for i < len(s) && !isDigit(s[i]) {
		i++
	}
	j := i
	for j < len(s) && isDigit(s[j]) {
		j++
	}
	if i == j {
		return 0
	}
	n, _ := strconv.ParseUint(s[i:j], 10, 64)
	return n
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
