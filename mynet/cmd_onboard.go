package mynet

// cmdOnboard — 终端首次配置向导（Linux 安装后的一键接入）。
//
// 早期「交互只放 Web 页面 / LuCI，命令行只提供非交互原语」的裁定（见 cmd_auth.go、
// cmd_node.go 的注释）在 2026-12-21 由用户改为：Linux 终端安装后要能直接输入
// email / password 登录、选择或创建节点。本文件是那条产品路径的实现，只覆盖
// 终端形态；OpenWrt 仍由浏览器（LuCI 向导）完成。
//
// 复用的仍是既有非交互原语（loginCredential / setup / config keys / pull / apply /
// service），不在这里另写一份写入逻辑；每一步以子进程调用同一份 mynet 二进制，
// 出错按退出码和 `--json` 信封里的 error 字段判断（只对前三个 JSON 步骤生效）。

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	"github.com/mynet-club/mynet_agent/shared/creds"
)

const onboardUsage = `用法: mynet onboard

终端首次配置向导（Linux）：
  1. 输入 MyNet 账号的 email / password 登录
  2. 选择网络区（有多个时才问）
  3. 选择已有节点，或创建新节点
  4. 下载配置并启动隧道（setup → keys ensure/sync → pull → apply → service start）

OpenWrt 请用浏览器打开 LuCI 的 MyNet 设置向导完成同样的事。
`

// onboardNode 是向导展示/选择用的节点摘要。
type onboardNode struct {
	ID      string
	Name    string
	VPNType string
	IP      string
}

// onboardAPI 是向导依赖的云端动作面（单元测试注入假实现）。
type onboardAPI interface {
	Login(email, password string) (*Credential, error)
	Tenants(cred *Credential) ([]tenantEntry, error)
	Nodes(cred *Credential) ([]onboardNode, error)
	BindMachine(cred *Credential, nodeID, machineID string) error
	AutoCreate(cred *Credential, nodeName, vpnType, machineID string) (onboardNode, error)
}

// liveOnboardAPI 走既有的 backClient（CLI → 本机中继 → gateway → 后端）。
type liveOnboardAPI struct{}

func (liveOnboardAPI) Login(email, password string) (*Credential, error) {
	return loginCredential(email, password, "")
}

func (liveOnboardAPI) Tenants(cred *Credential) ([]tenantEntry, error) {
	return fetchTenantList(newBackClientFor(cred))
}

func (liveOnboardAPI) Nodes(cred *Credential) ([]onboardNode, error) {
	rows, err := allCloudNodes(newBackClientFor(cred))
	if err != nil {
		return nil, err
	}
	out := make([]onboardNode, 0, len(rows))
	for _, row := range rows {
		m, _ := row.(map[string]any)
		if m == nil {
			continue
		}
		out = append(out, onboardNode{
			ID:      anyToStr(m["node_id"]),
			Name:    firstStr(m, "node_name", "name"),
			VPNType: joinIfSlice(m["vpn_type"]),
			IP:      long2ip(m["node_ip"]),
		})
	}
	return out, nil
}

func (liveOnboardAPI) BindMachine(cred *Credential, nodeID, machineID string) error {
	c := newBackClientFor(cred)
	raw, code, err := c.doJSON("POST", "/api/v1/nodes/"+nodeID+"/bind-machine", map[string]string{
		"machine_id": machineID,
	})
	if err != nil {
		return errors.New(onboardErrorMessage(raw, code, err))
	}
	return nil
}

func (liveOnboardAPI) AutoCreate(cred *Credential, nodeName, vpnType, machineID string) (onboardNode, error) {
	c := newBackClientFor(cred)
	raw, code, err := c.doJSON("POST", "/api/v1/nodes/auto-create", map[string]string{
		"machine_id": machineID,
		"node_name":  nodeName,
		"vpn_type":   vpnType,
		"device_os":  runtime.GOOS,
	})
	if err != nil {
		return onboardNode{}, errors.New(onboardErrorMessage(raw, code, err))
	}
	var env struct {
		Success bool `json:"success"`
		Data    struct {
			Node struct {
				NodeID   any    `json:"node_id"`
				NodeName string `json:"node_name"`
				VPNType  string `json:"vpn_type"`
				NodeIP   any    `json:"node_ip"`
			} `json:"node"`
		} `json:"data"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return onboardNode{}, fmt.Errorf("解析创建节点响应失败: %v", err)
	}
	if !env.Success || anyToStr(env.Data.Node.NodeID) == "" {
		return onboardNode{}, fmt.Errorf("创建节点未成功: %s", env.Message)
	}
	return onboardNode{
		ID:      anyToStr(env.Data.Node.NodeID),
		Name:    env.Data.Node.NodeName,
		VPNType: env.Data.Node.VPNType,
		IP:      long2ip(env.Data.Node.NodeIP),
	}, nil
}

// onboardErrorMessage 优先取后端业务信封里的 message（如 409 的在线保护原因），
// 没有信封才回落到 HTTP 错误字符串。
func onboardErrorMessage(raw []byte, code int, err error) string {
	var env struct {
		Message   string `json:"message"`
		Error     string `json:"error"`
		ErrorCode string `json:"error_code"`
	}
	if len(raw) > 0 && json.Unmarshal(raw, &env) == nil {
		msg := strings.TrimSpace(env.Message)
		if msg == "" {
			msg = strings.TrimSpace(env.Error)
		}
		if msg != "" {
			return msg
		}
	}
	if err != nil {
		return err.Error()
	}
	return fmt.Sprintf("HTTP %d", code)
}

// onboardStep 是接入序列里的一步；json 表示该子命令输出 JSON 信封、要用 error 字段判失败。
type onboardStep struct {
	title string
	args  []string
	json  bool
}

// onboardSteps 与 mynetd localapi handleConfigConnect 的序列保持一致：
// 云端绑定/创建完成 → setup --online → keys ensure → keys sync --connect → pull
// → apply --active → service start → apply --auto。
func onboardSteps(tenant string, node onboardNode) []onboardStep {
	return []onboardStep{
		{"选择网络身份", []string{"setup", "--online", "--tenant", tenant, "--node-id", node.ID, "--vpn-type", node.VPNType}, false},
		{"准备本机密钥", []string{"config", "keys", "ensure", "--json"}, true},
		{"同步公钥并发布配置", []string{"config", "keys", "sync", "--connect", "--json"}, true},
		{"下载节点配置", []string{"config", "pull", "--download-only", "--json"}, true},
		{"生成运行配置", []string{"apply", "--active"}, false},
		{"启动隧道", []string{"service", "start", node.VPNType}, false},
		{"应用系统路由", []string{"apply", "--auto"}, false},
	}
}

func runOnboardSteps(tenant string, node onboardNode) error {
	steps := onboardSteps(tenant, node)
	for i, st := range steps {
		fmt.Printf("\n[%d/%d] %s…\n", i+1, len(steps), st.title)
		if err := runOnboardStep(st); err != nil {
			return fmt.Errorf("%s：%w", st.title, err)
		}
	}
	return nil
}

func runOnboardStep(st onboardStep) error {
	exe := strings.TrimSpace(os.Getenv("MYNET_BIN"))
	if exe == "" {
		p, err := os.Executable()
		if err != nil {
			return fmt.Errorf("无法定位 mynet 可执行文件: %v", err)
		}
		exe = p
	}
	cmd := exec.Command(exe, st.args...)
	cmd.Env = os.Environ()
	var captured bytes.Buffer
	// 始终捕获 stdout：JSON 步骤要检查信封；人也能同时看到原命令输出。
	cmd.Stdout = io.MultiWriter(os.Stdout, &captured)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return err
	}
	if st.json {
		var m map[string]any
		if json.Unmarshal(captured.Bytes(), &m) == nil {
			if msg, ok := m["error"].(string); ok && strings.TrimSpace(msg) != "" {
				return errors.New(msg)
			}
		}
	}
	return nil
}

// onboardSession 把交互（可注入 in/out/readSecret）与云端动作面（onboardAPI）、
// 接入序列（runSteps）分开，测试不需要真的登录或改系统。
type onboardSession struct {
	in         *bufio.Reader
	out        io.Writer
	api        onboardAPI
	machineID  string
	hostname   string
	readSecret func() (string, error)
	runSteps   func(tenant string, node onboardNode) error
}

func newOnboardSession() *onboardSession {
	s := &onboardSession{
		in:        bufio.NewReader(os.Stdin),
		out:       os.Stdout,
		api:       liveOnboardAPI{},
		machineID: creds.MachineID(),
	}
	if h, err := os.Hostname(); err == nil {
		s.hostname = strings.TrimSpace(h)
	}
	s.readSecret = func() (string, error) {
		return onboardReadSecret(os.Stdin, s.out, func() (string, error) { return s.readLine() })
	}
	s.runSteps = runOnboardSteps
	return s
}

func (s *onboardSession) readLine() (string, error) {
	line, err := s.in.ReadString('\n')
	if err != nil {
		if errors.Is(err, io.EOF) && line != "" {
			return strings.TrimRight(line, "\r\n"), nil
		}
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// ask 读一行；空输入回落到 def（def 为空时返回空串，由调用方判非法）。
func (s *onboardSession) ask(label, def string) (string, error) {
	if def != "" {
		fmt.Fprintf(s.out, "%s [%s]: ", label, def)
	} else {
		fmt.Fprintf(s.out, "%s: ", label)
	}
	line, err := s.readLine()
	if err != nil {
		return "", err
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return def, nil
	}
	return line, nil
}

func (s *onboardSession) confirm(label string, def bool) bool {
	hint := "[Y/n]"
	if !def {
		hint = "[y/N]"
	}
	fmt.Fprintf(s.out, "%s %s ", label, hint)
	line, err := s.readLine()
	if err != nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "":
		return def
	case "y", "yes":
		return true
	default:
		return false
	}
}

func (s *onboardSession) login() (*Credential, error) {
	for {
		email, err := s.ask("邮箱", "")
		if err != nil {
			return nil, errors.New("输入已结束，已取消")
		}
		if email == "" {
			return nil, errors.New("已取消")
		}
		fmt.Fprint(s.out, "密码（输入不回显）: ")
		password, err := s.readSecret()
		if err != nil {
			return nil, fmt.Errorf("读取密码失败: %v", err)
		}
		password = strings.TrimRight(password, "\r\n")
		if password == "" {
			fmt.Fprintln(s.out, "密码不能为空")
			continue
		}
		cred, err := s.api.Login(email, password)
		if err != nil {
			fmt.Fprintf(s.out, "✗ %v\n", err)
			if !s.confirm("重试登录？", true) {
				return nil, errors.New("已取消")
			}
			continue
		}
		fmt.Fprintf(s.out, "✓ 已登录：%s\n", cred.UserEmail)
		return cred, nil
	}
}

func (s *onboardSession) chooseTenant(cred *Credential) (string, error) {
	list, err := s.api.Tenants(cred)
	if err != nil {
		return "", err
	}
	if len(list) == 0 {
		return "", errors.New("账号下没有可用的网络区")
	}
	if len(list) == 1 {
		if cred.TenantID != list[0].ID {
			cred.TenantID = list[0].ID
			_ = SaveCredential(cred)
		}
		return list[0].ID, nil
	}
	fmt.Fprintln(s.out, "选择网络区：")
	def := 1
	for i, t := range list {
		if t.ID == cred.TenantID {
			def = i + 1
		}
		fmt.Fprintf(s.out, "  %d) %s (%s)\n", i+1, t.Name, t.ID)
	}
	for {
		v, err := s.ask("网络区编号", strconv.Itoa(def))
		if err != nil {
			return "", errors.New("输入已结束，已取消")
		}
		i, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || i < 1 || i > len(list) {
			fmt.Fprintln(s.out, "请输入上面的编号")
			continue
		}
		chosen := list[i-1].ID
		if chosen != cred.TenantID {
			cred.TenantID = chosen
			if err := SaveCredential(cred); err != nil {
				return "", fmt.Errorf("保存网络区选择失败: %v", err)
			}
		}
		return chosen, nil
	}
}

// pickVPNType 后端 vpn_type 是 string[]：单值直接用；多值要求用户显式选一个。
func (s *onboardSession) pickVPNType(raw string) (string, error) {
	parts := strings.Split(raw, ",")
	var valid []string
	for _, p := range parts {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "gnb" || p == "wireguard" {
			valid = append(valid, p)
		}
	}
	if len(valid) == 1 {
		return valid[0], nil
	}
	if len(valid) == 0 {
		return "gnb", nil
	}
	for {
		v, err := s.ask("该设备支持 "+strings.Join(valid, "/")+"，选择 VPN 类型", "gnb")
		if err != nil {
			return "", errors.New("输入已结束，已取消")
		}
		v = strings.ToLower(strings.TrimSpace(v))
		for _, ok := range valid {
			if v == ok {
				return v, nil
			}
		}
		fmt.Fprintln(s.out, "请输入 gnb 或 wireguard")
	}
}

func (s *onboardSession) createNode(cred *Credential) (onboardNode, error) {
	defName := strings.TrimSpace(s.hostname)
	if len([]rune(defName)) < 2 {
		defName = "mynet-node"
	}
	for {
		name, err := s.ask("新节点名称", defName)
		if err != nil {
			return onboardNode{}, errors.New("输入已结束，已取消")
		}
		name = strings.TrimSpace(name)
		if len([]rune(name)) < 2 {
			fmt.Fprintln(s.out, "节点名称至少 2 个字符")
			continue
		}
		vt, err := s.ask("VPN 类型（gnb/wireguard）", "gnb")
		if err != nil {
			return onboardNode{}, errors.New("输入已结束，已取消")
		}
		vt = strings.ToLower(strings.TrimSpace(vt))
		if vt != "gnb" && vt != "wireguard" {
			fmt.Fprintln(s.out, "请输入 gnb 或 wireguard")
			continue
		}
		fmt.Fprintf(s.out, "创建节点 %s…\n", name)
		node, err := s.api.AutoCreate(cred, name, vt, s.machineID)
		if err != nil {
			fmt.Fprintf(s.out, "✗ %v\n", err)
			if !s.confirm("重试创建？", true) {
				return onboardNode{}, errors.New("已取消")
			}
			continue
		}
		fmt.Fprintln(s.out, "✓ 已创建并部署到本机")
		return node, nil
	}
}

func (s *onboardSession) chooseNode(cred *Credential) (onboardNode, error) {
	for {
		list, err := s.api.Nodes(cred)
		if err != nil {
			return onboardNode{}, err
		}
		if len(list) == 0 {
			fmt.Fprintln(s.out, "当前网络区没有节点，创建新节点。")
			return s.createNode(cred)
		}
		fmt.Fprintln(s.out, "已有节点：")
		for i, n := range list {
			fmt.Fprintf(s.out, "  %d) %s\n     ID %s · %s · %s\n", i+1, n.Name, n.ID, n.VPNType, n.IP)
		}
		v, err := s.ask("选择节点编号，或输入 n 创建新节点，q 退出", "")
		if err != nil {
			return onboardNode{}, errors.New("输入已结束，已取消")
		}
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "q", "quit", "exit":
			return onboardNode{}, errors.New("已取消")
		case "n", "new":
			node, err := s.createNode(cred)
			if err != nil {
				if err.Error() == "已取消" {
					return onboardNode{}, err
				}
				fmt.Fprintf(s.out, "✗ %v\n", err)
				continue
			}
			return node, nil
		}
		idx, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || idx < 1 || idx > len(list) {
			fmt.Fprintln(s.out, "请输入上面的编号")
			continue
		}
		n := list[idx-1]
		vt, err := s.pickVPNType(n.VPNType)
		if err != nil {
			return onboardNode{}, err
		}
		n.VPNType = vt
		fmt.Fprintf(s.out, "把节点 %s 绑定到本机…\n", n.ID)
		if err := s.api.BindMachine(cred, n.ID, s.machineID); err != nil {
			fmt.Fprintf(s.out, "✗ %v\n", err)
			fmt.Fprintln(s.out, "  换一个节点，或输入 n 创建新节点。")
			continue
		}
		fmt.Fprintln(s.out, "✓ 节点已绑定到本机")
		return n, nil
	}
}

func (s *onboardSession) run() int {
	fmt.Fprintln(s.out, "MyNet 终端配置向导")
	fmt.Fprintln(s.out, "  登录 MyNet 账号 → 选择已有节点或创建新节点 → 接入本机")

	cred := LoadCredential()
	if cred == nil {
		if e := CredentialErr(); e != "" {
			fmt.Fprintln(s.out, "⚠", e)
		}
		var err error
		cred, err = s.login()
		if err != nil {
			fmt.Fprintf(s.out, "✗ %v\n", err)
			return 1
		}
	} else {
		fmt.Fprintf(s.out, "已登录：%s\n", cred.UserEmail)
	}

	tenant, err := s.chooseTenant(cred)
	if err != nil {
		fmt.Fprintf(s.out, "✗ %v\n", err)
		return 1
	}
	node, err := s.chooseNode(cred)
	if err != nil {
		fmt.Fprintf(s.out, "✗ %v\n", err)
		return 1
	}

	fmt.Fprintf(s.out, "\n节点：%s (%s) · %s\n", node.Name, node.ID, node.VPNType)
	fmt.Fprintln(s.out, "开始接入本机…")
	if err := s.runSteps(tenant, node); err != nil {
		fmt.Fprintf(s.out, "✗ 接入失败：%v\n", err)
		fmt.Fprintln(s.out, "  修正后重跑：sudo mynet onboard")
		return 1
	}
	fmt.Fprintln(s.out, "\n✓ 配置完成。查看状态：sudo mynet status")
	return 0
}

func cmdOnboard(args []string) int {
	for _, a := range args {
		switch a {
		case "-h", "--help", "help":
			fmt.Print(onboardUsage)
			return 0
		default:
			fmt.Fprintf(os.Stderr, "未知参数 %s\n%s", a, onboardUsage)
			return 2
		}
	}
	if onboardIsOpenWrtRuntime() {
		printOpenWrtBrowserGuide(os.Stdout, openwrtLanIP())
		return 2
	}
	if !onboardIsTerminal(os.Stdin) {
		fmt.Fprintln(os.Stderr, "mynet onboard 需要在交互式终端中运行。")
		fmt.Fprintln(os.Stderr, "  安装脚本会自动启动它；手动请直接运行 sudo mynet onboard。")
		fmt.Fprintln(os.Stderr, "  非交互场景：mynet auth login --email … --password-stdin，再用 mynet node claim。")
		return 2
	}
	return newOnboardSession().run()
}

// onboardIsOpenWrtRuntime 在非 linux 构建上也要能判断（命令面跨平台编译）。
func onboardIsOpenWrtRuntime() bool {
	if _, err := os.Stat("/etc/openwrt_release"); err == nil {
		return true
	}
	if _, err := os.Stat("/sbin/procd"); err == nil {
		if _, err := os.Stat("/etc/systemd/system"); err != nil {
			return true
		}
	}
	return false
}
