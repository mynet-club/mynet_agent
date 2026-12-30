package driver

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/logger"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// WireGuardDriver 只读 + 生命周期。状态使用原生控制接口。
type WireGuardDriver struct {
	Interface string
	NodeID    int64
	ConfPath  string
	Exec      func(name string, args ...string) ([]byte, error)
	// Addresses 本机接口地址（NetworkIntent.Addresses），渲染进 wg-quick 配置的
	// `Address =`。**bring-up 必需**：wg-quick 与 OpenWrt init 的 ip+wg 兜底都从这里读
	// （`sed -n 's/^Address…'`），而 `wg setconf/syncconf` 不吃这个键（R7：crypto 与
	// 网络分开）—— 所以它只进 conf、不进热同步。
	Addresses []string
}

// NewWireGuardDriver 不猜接口名。
//
// 曾经这里 `iface == "" → "wg0"`：接口名决定流量进哪条隧道，属于阻断性配置，
// 兜底出来的名字在多 zone 共存的机器上往往是**别人的接口**，而 wg 侧只要名字能
// 建起来就不报错。名字的权威是 bundle 的 node.interface，由 domain.BundleEnvelope.TunDevice()
// 解析并校验；解析不出来应当在调用方报错退出，而不是在这里造一个默认名。
func NewWireGuardDriver(iface string, nodeID int64) *WireGuardDriver {
	return &WireGuardDriver{
		Interface: iface,
		NodeID:    nodeID,
		Exec:      execCombined,
	}
}

func (d *WireGuardDriver) GetDriverType() domain.VPNDriverType {
	return domain.DriverTypeWireGuard
}

func (d *WireGuardDriver) IsAvailable() bool {
	return d.Refresh() == nil
}

func (d *WireGuardDriver) IsProcessAlive() bool { return d.IsAvailable() }

func (d *WireGuardDriver) Capabilities() domain.DriverCaps {
	// A-8：wg 无 Discovery / 无 Proxy。
	// HotReload=true：Reload 走 `wg syncconf`（只同步 WG 协议状态，不断链路），
	// 不可用时回落 Stop+Start（见 Reload）。
	return domain.DriverCaps{
		HotReload:       true,
		Discovery:       false,
		Proxy:           false,
		CustomKeyUpload: true,
	}
}

func (d *WireGuardDriver) Refresh() error {
	_, err := d.GetAllPeers()
	return err
}

func (d *WireGuardDriver) GetAllPeers() ([]*domain.VPNPeer, error) {
	c, err := wgctrl.New()
	if err != nil {
		return nil, err
	}
	defer c.Close()
	dev, err := c.Device(d.Interface)
	if err != nil {
		return nil, err
	}
	return wireGuardPeers(dev), nil
}

// FirstWireGuard preserves the previous first-interface policy. Only expose
// the same public status fields as GetAllPeers, never the raw device.
func FirstWireGuard() (string, []*domain.VPNPeer, error) {
	c, err := wgctrl.New()
	if err != nil {
		return "", nil, err
	}
	defer c.Close()
	devices, err := c.Devices()
	if err != nil || len(devices) == 0 {
		return "", nil, err
	}
	return devices[0].Name, wireGuardPeers(devices[0]), nil
}

func wireGuardPeers(dev *wgtypes.Device) []*domain.VPNPeer {
	var peers []*domain.VPNPeer
	for i, p := range dev.Peers {
		var ips []string
		for _, ip := range p.AllowedIPs {
			ips = append(ips, ip.String())
		}
		status := "offline"
		if !p.LastHandshakeTime.IsZero() && time.Since(p.LastHandshakeTime) < 2*time.Minute {
			status = "online"
		}
		endpoint := "(none)"
		if p.Endpoint != nil {
			endpoint = p.Endpoint.String()
		}
		allowed := strings.Join(ips, ",")
		peers = append(peers, &domain.VPNPeer{
			PeerID: int64(i + 1), VirtualIP: allowed, AllowedIPs: allowed,
			ConnectionStatus: status, Endpoint: endpoint,
			RxBytes: uint64(p.ReceiveBytes), TxBytes: uint64(p.TransmitBytes),
			LastHandshake: p.LastHandshakeTime,
		})
	}
	return peers
}

func (d *WireGuardDriver) GetOnlinePeers() ([]*domain.VPNPeer, error) {
	all, err := d.GetAllPeers()
	if err != nil {
		return nil, err
	}
	var up []*domain.VPNPeer
	for _, p := range all {
		if p.IsOnline() {
			up = append(up, p)
		}
	}
	return up, nil
}

func (d *WireGuardDriver) GetPeer(peerID int64) (*domain.VPNPeer, error) {
	all, err := d.GetAllPeers()
	if err != nil {
		return nil, err
	}
	for _, p := range all {
		if p.PeerID == peerID {
			return p, nil
		}
	}
	return nil, fmt.Errorf("peer %d not found", peerID)
}

func (d *WireGuardDriver) GetLocalPeer() (*domain.VPNPeer, error) {
	return &domain.VPNPeer{NodeID: d.NodeID, IsLocal: true}, nil
}

func (d *WireGuardDriver) GetNetworkSummary() (*domain.VPNNetworkSummary, error) {
	peers, err := d.GetAllPeers()
	if err != nil {
		return nil, err
	}
	online := 0
	var rx, tx uint64
	for _, p := range peers {
		if p.IsOnline() {
			online++
		}
		rx += p.RxBytes
		tx += p.TxBytes
	}
	return &domain.VPNNetworkSummary{
		TotalPeers:     len(peers),
		OnlinePeers:    online,
		TotalRxBytes:   rx,
		TotalTxBytes:   tx,
		IsProcessAlive: true, // Successful native read above proves the interface exists.
		LastUpdate:     time.Now(),
	}, nil
}

// confPathDefault wg 配置落**节点唯一存放位** conf/<form>/<nodeId>/wg.conf（D4-E）。
// 旧位 /etc/wireguard/<iface>.conf 退役 —— 装载换路径即用：`wg setconf/syncconf`
// 吃任意路径（wireguard.go SyncFromConfFile），OpenWrt init 兜底即 setconf 路线。
// form 由 mode.json 判；节点未定时落 conf/<form>/default/wg.conf。
func (d *WireGuardDriver) confPathDefault() string {
	form, nodeID := utils.ActiveNodeInfo()
	if d.NodeID > 0 {
		nodeID = strconv.FormatInt(d.NodeID, 10)
	}
	if nodeID == "" {
		nodeID = "default"
	}
	if p, err := utils.NodeRuntimePath(form, nodeID); err == nil {
		return filepath.Join(p, "wg.conf")
	}
	return "/etc/wireguard/" + d.Interface + ".conf"
}

// WGConfPath 当前（或默认）wg 配置路径 —— 节点唯一存放位 conf/<form>/<nodeId>/wg.conf。
func (d *WireGuardDriver) WGConfPath() string {
	if d.ConfPath != "" {
		return d.ConfPath
	}
	return d.confPathDefault()
}

// WriteConfig 旧契约：VPNBundle → wg-quick 配置（keys.self + peers）。
// 新链路请用 WriteIntent（BundleEnvelope.WireGuardIntent）。
func (d *WireGuardDriver) WriteConfig(b *domain.VPNBundle) error {
	if b == nil {
		return fmt.Errorf("wireguard: nil bundle")
	}
	text := RenderWGConfigFromBundle(b)
	if d.ConfPath == "" {
		d.ConfPath = d.confPathDefault()
	}
	return writeFile0600(d.ConfPath, []byte(text))
}

// WriteIntent A-5：WireGuardIntent → wg-quick 配置（intent 内已是 wg base64）。
func (d *WireGuardDriver) WriteIntent(w *domain.WireGuardIntent) error {
	if w == nil {
		return fmt.Errorf("wireguard: nil intent")
	}
	text := RenderWGConfig(w, d.Addresses)
	if d.ConfPath == "" {
		d.ConfPath = d.confPathDefault()
	}
	return writeFile0600(d.ConfPath, []byte(text))
}

// Start 起隧道。平台服务管理器在（OpenWrt/procd）→ 交给它 —— init 的
// `start_wg_interface` 有 `ip`+`wg` 兜底，而 wg-quick 在 OpenWrt **根本不存在**
// （wireguard-tools 不装它），自建必失败。
//
// D4-E：装载换路径即用 —— conf 在节点唯一存放位 conf/<form>/<nodeId>/wg.conf，
// 而 `wg-quick` 钉死 /etc/wireguard/<iface>.conf，随旧路径退役。冷启走
// `ip link add <iface> type wireguard` + `wg setconf <iface> <file>`（与 OpenWrt init
// 兜底同一路线）；macOS wireguard-go 起口后同走 setconf，Windows 走 WireGuard 服务的
// 复制式安装投影（方案 A），都不经这里建口。
// 旧位 /etc/wireguard/<iface>.conf 还在的未迁移节点，仍按 wg-quick 旧法兜底。
func (d *WireGuardDriver) Start() error {
	if handled, err := delegatePlatformService(d.Exec, "start"); handled {
		return err
	}
	if err := d.bringUp(); err != nil {
		if _, statErr := os.Stat("/etc/wireguard/" + d.Interface + ".conf"); statErr == nil {
			_, qerr := d.Exec("wg-quick", "up", d.Interface)
			return qerr
		}
		return err
	}
	return nil
}

func (d *WireGuardDriver) Stop() error {
	if handled, err := delegatePlatformService(d.Exec, "stop"); handled {
		return err
	}
	if err := d.teardown(); err != nil {
		if _, statErr := os.Stat("/etc/wireguard/" + d.Interface + ".conf"); statErr == nil {
			_, qerr := d.Exec("wg-quick", "down", d.Interface)
			return qerr
		}
		return err
	}
	return nil
}

// bringUp 冷启：ip link add + wg setconf + addr + up。
// 接口已在（wireguard-go / 服务已起）时只 setconf + up —— 不重复建口。
func (d *WireGuardDriver) bringUp() error {
	if _, err := d.Exec("wg", "show", d.Interface); err != nil {
		if out, lerr := d.Exec("ip", "link", "add", d.Interface, "type", "wireguard"); lerr != nil {
			if _, err2 := d.Exec("wg", "show", d.Interface); err2 != nil {
				return fmt.Errorf("wireguard: 建口 %s 失败（本平台需先起 wireguard-go / WireGuard 服务）: %w (%s)",
					d.Interface, lerr, strings.TrimSpace(string(out)))
			}
		}
	}
	if err := d.setconfFromConfFile(); err != nil {
		return err
	}
	for _, a := range d.Addresses {
		if a == "" {
			continue
		}
		if out, err := d.Exec("ip", "addr", "add", a, "dev", d.Interface); err != nil {
			// 已存在不算错（幂等重装）
			if !strings.Contains(string(out), "File exists") && !strings.Contains(string(out), "exists") {
				return fmt.Errorf("wireguard: ip addr add %s: %w (%s)", a, err, strings.TrimSpace(string(out)))
			}
		}
	}
	if out, err := d.Exec("ip", "link", "set", d.Interface, "up"); err != nil {
		return fmt.Errorf("wireguard: ip link set up: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// teardown 拆口（ip link del）。不按名字杀进程 —— wg 无常驻进程。
func (d *WireGuardDriver) teardown() error {
	if out, err := d.Exec("ip", "link", "set", d.Interface, "down"); err != nil {
		return fmt.Errorf("wireguard: ip link set down: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := d.Exec("ip", "link", "del", d.Interface); err != nil {
		return fmt.Errorf("wireguard: ip link del: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// setconfFromConfFile 冷启装载：盘上配置剥成 wg 形态后 `wg setconf <iface> <file>`
// （setconf 吃任意路径，正是「装载换路径即用」的判据）。
// 路径走 WGConfPath()：ConfPath 未显式给时推节点唯一存放位（不读空路径）。
func (d *WireGuardDriver) setconfFromConfFile() error {
	path := d.WGConfPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("wireguard: 读 %s: %w", path, err)
	}
	tmp, err := writeStrippedWGTemp(string(raw))
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if out, err := d.Exec("wg", "setconf", d.Interface, tmp); err != nil {
		return fmt.Errorf("wg setconf %s: %w (%s)", d.Interface, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// writeStrippedWGTemp 把 wg-quick 格式剥成 setconf/syncconf 认的形态落临时文件。
func writeStrippedWGTemp(text string) (string, error) {
	tmp, err := os.CreateTemp("", "mynet-wg-conf-*.conf")
	if err != nil {
		return "", err
	}
	if _, err := tmp.WriteString(StripWGQuickKeys(text)); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return "", err
	}
	return tmp.Name(), nil
}

// wgQuickOnlyKeys 只属于 wg-quick、`wg setconf/syncconf` **不认**的键
// （wg-quick strip 干的就是剔掉它们；不剔 syncconf 直接语法错）。
// ⚠️ `FwMark`/`Fwmark` 是 **wg 自己的键**，不能剔。Address/MTU/DNS 归 L6（NetworkIntent）。
var wgQuickOnlyKeys = map[string]bool{
	"address": true, "mtu": true, "table": true, "dns": true,
	"preup": true, "postup": true, "predown": true, "postdown": true, "saveconfig": true,
}

// StripWGQuickKeys 把 wg-quick 配置剥成 `wg setconf/syncconf` 认的形态：
// 丢掉 wg-quick 专有键，保留 [Interface]/[Peer] 段与 wg 自己的键。
//
// 为什么自己剥而不用 `wg-quick strip`：那是 wg-quick 的子命令，而 **OpenWrt 没有
// wg-quick**（只有 wg）—— 用它等于把热同步钉死在有 wg-quick 的平台上。
func StripWGQuickKeys(text string) string {
	out := make([]string, 0, 16)
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "[") {
			out = append(out, line)
			continue
		}
		key := t
		if i := strings.IndexByte(t, '='); i >= 0 {
			key = strings.TrimSpace(t[:i])
		}
		if wgQuickOnlyKeys[strings.ToLower(key)] {
			continue
		}
		out = append(out, line)
	}
	return strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n"
}

// SyncFromConfFile 热同步：把盘上的配置剥成 wg 形态后 `wg syncconf <iface> <file>`。
//
// 只同步 **WG 协议状态**（私钥/端口/对端/AllowedIPs），**不含** Address/MTU/Table/
// FIB/rule/firewall —— 那些归 L6（driver-abstraction.md R7：两部分分开验证）。
// 接口不在时报错（syncconf 不能建口，先 up）。
func (d *WireGuardDriver) SyncFromConfFile() error {
	if _, err := d.Exec("wg", "show", d.Interface); err != nil {
		return fmt.Errorf("wireguard: 接口 %s 不在，不能 syncconf（应先 up）: %w", d.Interface, err)
	}
	path := d.WGConfPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("wireguard: 读 %s: %w", path, err)
	}
	tmp, err := writeStrippedWGTemp(string(raw))
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if out, err := d.Exec("wg", "syncconf", d.Interface, tmp); err != nil {
		return fmt.Errorf("wg syncconf %s: %w (%s)", d.Interface, err, strings.TrimSpace(string(out)))
	}

	return nil
}

// Reload 热重载优先：接口在跑 → `wg syncconf`（不断链路）；不在/失败 → 回落冷启 Stop+Start。
//
// 回落是契约的一部分（vpn_lifecycle_driver.go：HotReload 语义下 Reload 仍须能把状态带到位）；
// 但回落**要说话** —— 否则「syncconf 一直失败、一直偷偷冷启」会被当成热重载其实是通了。
func (d *WireGuardDriver) Reload() error {
	log := logger.Comp("driver")
	if err := d.SyncFromConfFile(); err == nil {
		log.Info("wireguard syncconf 热同步完成", "iface", d.Interface)
		return nil
	} else {
		log.Info("wireguard 热同步不可用，回落", "iface", d.Interface, "err", err)
	}
	// OpenWrt 等由平台拥有的形态：交给它 restart（它自己按 VPN_TYPE 起 gnb|wg）。
	if handled, err := delegatePlatformService(d.Exec, "restart"); handled {
		return err
	}
	_ = d.Stop()

	return d.Start()
}

func (d *WireGuardDriver) Status() (*domain.DriverStatus, error) {
	return &domain.DriverStatus{
		Running: d.IsAvailable(),
		NodeID:  strconv.FormatInt(d.NodeID, 10),
	}, nil
}

// ---- dump 解析 ----

type wgRow struct {
	isPeer     bool
	peerNum    int64
	nodeID     int64
	publicKey  string
	endpoint   string
	allowedIPs []string
	handshake  bool
	rx, tx     uint64
	lastHS     time.Time
	listenPort int
}

func parseWGDump(s string) []wgRow {
	var rows []wgRow
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i, line := range lines {
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if i == 0 && len(f) >= 3 {
			// wg dump 接口行: private_key, public_key, listen_port, fwmark
			port, _ := strconv.Atoi(f[2])
			rows = append(rows, wgRow{listenPort: port, publicKey: f[1]})
			continue
		}
		if len(f) < 7 {
			continue
		}
		rx, _ := strconv.ParseUint(f[5], 10, 64)
		tx, _ := strconv.ParseUint(f[6], 10, 64)
		var hs time.Time
		ok := false
		if ts, err := strconv.ParseInt(f[4], 10, 64); err == nil && ts > 0 {
			hs = time.Unix(ts, 0)
			ok = time.Since(hs) < 2*time.Minute
		}
		var ips []string
		if f[3] != "" {
			ips = strings.Split(f[3], ",")
		}
		rows = append(rows, wgRow{
			isPeer: true, peerNum: int64(i), publicKey: f[0],
			allowedIPs: ips, handshake: ok,
			endpoint: f[2], rx: rx, tx: tx, lastHS: hs,
		})
	}
	return rows
}

// RenderWGConfig A-5：WireGuardIntent → wg-quick 文本。
//
// addresses 非空时写进 `[Interface] Address = a1, a2` —— **不带地址的 wg 口起不来数据面**
// （gnb 由 address.conf 自带上口，wg 侧此前没人上：L6 的 `refresh-address` 是个只打印的桩）。
// 该键只属于 wg-quick / init 的 ip+wg 兜底，`wg setconf/syncconf` 不认（见 StripWGQuickKeys）。
func RenderWGConfig(w *domain.WireGuardIntent, addresses []string) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("PrivateKey = " + w.Interface.PrivateKey + "\n")
	if w.Interface.ListenPort > 0 {
		fmt.Fprintf(&b, "ListenPort = %d\n", w.Interface.ListenPort)
	}
	if len(addresses) > 0 {
		fmt.Fprintf(&b, "Address = %s\n", strings.Join(addresses, ", "))
	}
	// Table = off：proxy client 接管路由时，禁止 wg-quick 按 AllowedIPs 往主表写路由。
	// 否则目的集会被写进主表，连**本机自身**发往这些目的的流量一起卷进隧道
	// （spec/proxy-split.md §15.4 已下线的「主表 /32 钉扎」病）。模式值由 L5 投影设置。
	if w.Routing != nil && w.Routing.Mode == "off" {
		b.WriteString("Table = off\n")
	}
	for _, p := range w.Peers {
		b.WriteString("\n[Peer]\n")
		b.WriteString("PublicKey = " + p.PublicKey + "\n")
		if p.PresharedKey != nil && *p.PresharedKey != "" {
			b.WriteString("PresharedKey = " + *p.PresharedKey + "\n")
		}
		if p.BootstrapEndpoint != nil && *p.BootstrapEndpoint != "" {
			b.WriteString("Endpoint = " + *p.BootstrapEndpoint + "\n")
		}
		if len(p.AllowedIPs) > 0 {
			b.WriteString("AllowedIPs = " + strings.Join(p.AllowedIPs, ", ") + "\n")
		}
		if p.PersistentKeepaliveSecs > 0 {
			fmt.Fprintf(&b, "PersistentKeepalive = %d\n", p.PersistentKeepaliveSecs)
		}
	}
	return b.String()
}

// RenderWGConfigFromBundle 旧 VPNBundle 路径（keys.self + peers）。
func RenderWGConfigFromBundle(b *domain.VPNBundle) string {
	var sb strings.Builder
	sb.WriteString("[Interface]\n")
	sb.WriteString("PrivateKey = " + b.Keys.Self.Private + "\n")
	if b.Node.ListenPort > 0 {
		fmt.Fprintf(&sb, "ListenPort = %d\n", b.Node.ListenPort)
	}
	for _, p := range b.Peers {
		sb.WriteString("\n[Peer]\n")
		sb.WriteString("PublicKey = " + p.PublicKey + "\n")
		if p.Endpoint != "" {
			sb.WriteString("Endpoint = " + p.Endpoint + "\n")
		}
		if len(p.AllowedIPs) > 0 {
			sb.WriteString("AllowedIPs = " + strings.Join(p.AllowedIPs, ", ") + "\n")
		}
	}
	return sb.String()
}
