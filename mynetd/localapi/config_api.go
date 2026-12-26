package localapi

// 本地面板配置面：HTTP 壳。配置读写/密钥/切换全在执行器 `mynet config`。
//
// 边界（AGENTS.md §1.2 mynetd 纯通信）：
//   - 这里只做路由、请求解析、调 Ops、套 {success,data}
//   - 不 import shared/config · mynet/keys —— 不碰配置文件格式
//   - 切换后经 Ops 跑 `apply --active` 重生投影
//
// 执行器契约：`mynet config … --json` 在 stdout 吐**一个** JSON 对象。

import (
	"github.com/mynet-club/mynet_agent/shared/utils"

	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/mynet-club/mynet_agent/mynetd/nodes"
	"github.com/mynet-club/mynet_agent/shared/tunnelstate"
)

func (s *Server) registerConfigRoutes() {
	s.registerNodeNameRoutes()
	s.mux.HandleFunc("/api/v1/config/mode", s.withConfigMutation(s.handleConfigMode))
	s.mux.HandleFunc("/api/v1/config/tenants", getOnly(s.handleConfigTenants))
	s.mux.HandleFunc("/api/v1/config/active", s.withConfigMutation(s.handleConfigActive))
	s.mux.HandleFunc("/api/v1/config/activate-connect", s.withConfigMutation(s.handleConfigActive))
	s.mux.HandleFunc("/api/v1/config/keys", s.withConfigMutation(s.handleConfigKeys))
	s.mux.HandleFunc("/api/v1/config/identity", getOnly(s.handleConfigIdentity))
	s.mux.HandleFunc("/api/v1/config/runtime", getOnly(s.handleConfigRuntime))
	s.mux.HandleFunc("/api/v1/config/cloud", getOnly(s.handleConfigCloud))
	s.mux.HandleFunc("/api/v1/config/connect", s.withConfigMutation(s.handleConfigConnect))
	s.mux.HandleFunc("/api/v1/config/prepare", s.withConfigMutation(s.handleConfigPrepare))
	s.mux.HandleFunc("/api/v1/plugins", getOnly(s.handlePlugins))
	s.mux.HandleFunc("/api/v1/config/apply", s.withConfigMutation(s.handleConfigApply))
}

// GET /api/v1/config/cloud — 账号下完整的云端设备清单。
// 分页与 token 续期都由执行器处理；mynetd 只转发结构化结果。
func (s *Server) handleConfigCloud(w http.ResponseWriter, r *http.Request) {
	data, err := nodes.Cloud(s.opsJSON)
	if err != nil {
		// 云端会话失效必须 need_login=true，UI 才能引导重新登录（不能吞成 502）。
		status := http.StatusBadGateway
		if nodes.AuthExpired(err.Error()) {
			status = http.StatusUnauthorized
		}
		writeJSON(w, status, map[string]any{"success": false, "message": err.Error(), "need_login": status == http.StatusUnauthorized})
		return
	}
	writeJSON(w, 200, map[string]any{"success": true, "data": data})
}

// GET /api/v1/config/identity — 空间名/用户名/节点名
func (s *Server) handleConfigIdentity(w http.ResponseWriter, r *http.Request) {
	data, err := s.opsJSON([]string{"config", "identity", "--json"})
	if err != nil {
		writeJSON(w, 500, map[string]any{"success": false, "message": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"success": true, "data": data})
}

// GET /api/v1/config/runtime — node/route/address 原文 + 对端/网段计数；
// wireguard 形态补 wg_conf 原文（有则给，无则不造）。
func (s *Server) handleConfigRuntime(w http.ResponseWriter, r *http.Request) {
	data, err := s.opsJSON([]string{"config", "runtime", "--json"})
	if err != nil {
		writeJSON(w, 500, map[string]any{"success": false, "message": err.Error()})
		return
	}
	if dir, _ := data["gnb_conf"].(string); dir != "" {
		if b, rerr := os.ReadFile(filepath.Join(dir, "wg.conf")); rerr == nil {
			data["wg_conf"] = string(b)
		}
	}
	writeJSON(w, 200, map[string]any{"success": true, "data": data})
}

// opsJSON 调执行器并解开 stdout 的 JSON 对象。
func (s *Server) opsJSON(argv []string) (map[string]any, error) {
	out, err := s.readOps(argv)
	return decodeOpsObject(out, err)
}

// opsJSONStdin 同 opsJSON，但能喂 stdin —— 私钥/口令类输入走这里，**不进 argv**
// （argv 会进 `ps` 与 argv 回显面，见 redactArgv / C1-S1）。
func (s *Server) opsJSONStdin(argv []string, stdin string) (map[string]any, error) {
	out, err := s.execWithStdin(argv, stdin)
	return decodeOpsObject(out, err)
}

// decodeOpsObject 解开执行器输出的 JSON 对象（opsJSON / opsJSONStdin 共用尾巴）。
func decodeOpsObject(out any, err error) (map[string]any, error) {
	if err != nil {
		return nil, err
	}
	m, ok := out.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("执行器返回非对象")
	}
	if e, ok := m["error"]; ok && e != nil && e != "" {
		// 执行器 JSON 里的业务错误（如 {"error":"..."}）
		if es, ok := e.(string); ok && es != "" {
			return nil, fmt.Errorf("%s", es)
		}
	}
	stdout, _ := m["stdout"].(string)
	stdout = strings.TrimSpace(stdout)
	if stdout == "" {
		if errv, ok := m["error"]; ok {
			return nil, fmt.Errorf("%v", errv)
		}
		return nil, fmt.Errorf("执行器无输出")
	}
	var data map[string]any
	if err := json.Unmarshal([]byte(stdout), &data); err != nil {
		// 数组等形态由调用方处理；这里只接受对象
		return nil, fmt.Errorf("执行器输出非 JSON 对象: %w", err)
	}
	if e, ok := data["error"].(string); ok && e != "" {
		return nil, fmt.Errorf("%s", e)
	}
	return data, nil
}

// opsJSONRaw 同 opsJSON，但允许数组（tenants/plugins 列表）。
func (s *Server) opsJSONRaw(argv []string) (any, error) {
	if s.Ops == nil {
		s.Ops = defaultExecMynet
	}
	out, err := s.Ops(argv)
	if err != nil {
		return nil, err
	}
	m, ok := out.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("执行器返回非对象")
	}
	stdout, _ := m["stdout"].(string)
	stdout = strings.TrimSpace(stdout)
	if stdout == "" {
		if errv, ok := m["error"]; ok {
			return nil, fmt.Errorf("%v", errv)
		}
		return nil, fmt.Errorf("执行器无输出")
	}
	var data any
	if err := json.Unmarshal([]byte(stdout), &data); err != nil {
		return nil, fmt.Errorf("执行器输出非 JSON: %w", err)
	}
	return data, nil
}

// GET/POST /api/v1/config/keys —— 节点密钥（恢复通信）。
// 薄壳：读写都在执行器 `mynet config keys … --json`（B2 不碰配置文件）。
func (s *Server) handleConfigKeys(w http.ResponseWriter, r *http.Request) {
	// 拉取/生成前先看登录态：未登录时拉的配置是错的
	if r.Method == http.MethodGet {
		// GET keys 不要求登录（本地模式也要看密钥）
	} else {
		// 上传公钥/claim 需要登录 —— 由上层 wizard 控制
	}
	if r.Method == http.MethodGet {
		data, err := s.opsJSON([]string{"config", "keys", "show", "--json"})
		if err != nil {
			writeJSON(w, 500, map[string]any{"success": false, "message": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"success": true, "data": data})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]any{"success": false, "message": "GET|POST only"})
		return
	}
	var body struct {
		Generate   bool   `json:"generate"`
		PrivateHex string `json:"private_hex"`
		PublicHex  string `json:"public_hex"`
		NodeID     string `json:"node_id"`
		VPNType    string `json:"vpn_type"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, 400, map[string]any{"success": false, "message": "bad json"})
		return
	}

	var argv []string
	stdinText := ""
	switch {
	case body.Generate:
		argv = []string{"config", "keys", "generate", "--json"}
		if body.VPNType != "" {
			argv = append(argv, "--vpn", body.VPNType)
		}
		if body.NodeID != "" {
			argv = append(argv, "--node-id", body.NodeID)
		}
	case body.PrivateHex != "":
		// 公钥可省略 —— 执行器从私钥推导并做配对校验（私钥是身份源）。
		// ⚠️ 私钥走 **stdin**（--private-stdin）不进 argv：argv 会进 `ps`
		// 与 argv 回显面（C1-S1 私钥泄露）。对齐 auth login --password-stdin。
		argv = []string{"config", "keys", "set", "--json", "--private-stdin"}
		if body.PublicHex != "" {
			argv = append(argv, "--public", body.PublicHex)
		}
		if body.NodeID != "" {
			argv = append(argv, "--node-id", body.NodeID)
		}
		stdinText = body.PrivateHex + "\n"
	default:
		writeJSON(w, 400, map[string]any{"success": false, "message": "需要 generate=true 或 private_hex（公钥由私钥自动推导）"})
		return
	}

	var data map[string]any
	var err error
	if stdinText != "" {
		data, err = s.opsJSONStdin(argv, stdinText)
	} else {
		data, err = s.opsJSON(argv)
	}
	if err != nil {
		writeJSON(w, 500, map[string]any{"success": false, "message": sanitizeValue(err.Error())})
		return
	}
	writeJSON(w, 200, map[string]any{"success": true, "data": data})
}

// /api/v1/config/mode — GET 读激活态；POST 切换 local/online。
func (s *Server) handleConfigMode(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		data, err := s.opsJSON([]string{"config", "status", "--json"})
		if err != nil {
			writeJSON(w, 500, map[string]any{"success": false, "message": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"success": true, "data": data})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]any{"success": false, "message": "GET|POST only"})
		return
	}
	var body struct {
		Mode   string `json:"mode"`
		Tenant string `json:"tenant"`
		Node   string `json:"node"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, 400, map[string]any{"success": false, "message": "bad json"})
		return
	}

	var argv []string
	switch body.Mode {
	case "local":
		argv = []string{"config", "use", "local", "--json"}
	case "online":
		if body.Tenant == "" {
			writeJSON(w, 400, map[string]any{"success": false, "message": "online 需要 tenant"})
			return
		}
		argv = []string{"config", "use", "online", "--json", "--tenant", body.Tenant}
		if body.Node != "" {
			argv = append(argv, "--node", body.Node)
		}
	default:
		writeJSON(w, 400, map[string]any{"success": false, "message": "mode 必须是 local|online"})
		return
	}

	s.switchConfig(w, argv)
}

// GET /api/v1/config/tenants
func (s *Server) handleConfigTenants(w http.ResponseWriter, r *http.Request) {
	data, err := s.opsJSONRaw([]string{"config", "tenants", "--json"})
	if err != nil {
		writeJSON(w, 500, map[string]any{"success": false, "message": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"success": true, "data": data})
}

// POST /api/v1/config/active {"tenant":"t_1","node":"n1"}  同租户切节点
//
// setup_only=true —— 配置向导第②步「选节点」：只落 profile + mode.json
// （setup --online 的语义），**不**停旧驱动 / apply / start。此刻本机往往还没有
// 密钥与 bundle，走全量切换会停在 apply 阶段报缺密钥 —— 那不是失败，是流程没走完。
func (s *Server) handleConfigActive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]any{"success": false, "message": "POST only"})
		return
	}
	var body struct {
		Tenant    string `json:"tenant"`
		Node      string `json:"node"`
		SetupOnly bool   `json:"setup_only"`
		Connect   bool   `json:"connect"`
		VPNType   string `json:"vpn_type"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, 400, map[string]any{"success": false, "message": "bad json"})
		return
	}
	if body.Tenant == "" {
		writeJSON(w, 400, map[string]any{"success": false, "message": "需要 tenant"})
		return
	}
	if body.VPNType != "" && body.VPNType != "gnb" && body.VPNType != "wireguard" {
		writeJSON(w, 400, map[string]any{"success": false, "message": "不支持的 VPN 类型"})
		return
	}
	if body.Connect || r.URL.Path == "/api/v1/config/activate-connect" {
		if body.Node == "" {
			writeJSON(w, 400, map[string]any{"success": false, "message": "connect 需要 node"})
			return
		}
		writeConnection(w, s.nodeOperations().SetupAndConnect(body.Tenant, body.Node, body.VPNType, s.execMynetStd))
		return
	}
	if body.SetupOnly {
		if body.Node == "" {
			writeJSON(w, 400, map[string]any{"success": false, "message": "setup_only 需要 node"})
			return
		}
		argv := []string{"setup", "--online", "--tenant", body.Tenant, "--node-id", body.Node}
		if body.VPNType != "" {
			argv = append(argv, "--vpn-type", body.VPNType)
		}
		out, err := s.execMynetStd(argv)
		if err != nil {
			writeJSON(w, 400, map[string]any{"success": false, "stage": "setup",
				"message": "选节点失败: " + err.Error(), "data": sanitizeWizardOut(out)})
			return
		}
		writeJSON(w, 200, map[string]any{"success": true, "data": sanitizeWizardOut(out)})
		return
	}
	argv := []string{"config", "use", "online", "--json", "--tenant", body.Tenant}
	if body.Node != "" {
		argv = append(argv, "--node", body.Node)
	}
	s.switchConfig(w, argv)
}

// switchConfig 完成一次真正的运行上下文切换：停旧驱动 → 改激活配置 →
// 生成目标驱动投影 → 启动目标驱动 → 安装 OS 路由。浏览器只调用本地 URL，
// 每一步都经 Ops 落到 mynet command。
func (s *Server) switchConfig(w http.ResponseWriter, useArgv []string) {
	out := s.nodeOperations().Switch(useArgv)
	status := 500
	res := map[string]any{"success": false, "stage": out.Stage}
	if out.Data != nil {
		res["data"] = out.Data
	}
	if out.Driver != "" {
		res["driver"] = out.Driver
	}
	switch out.Stage {
	case "started":
		status = 200
		res["success"] = true
		res["stage"] = "running"
	case "routes":
		status = 200
		res["success"] = true
		res["warning"] = "节点已启动，但系统路由未完全应用: " + redactSecrets(out.Message)
	default:
		if out.Invalid {
			status = 400
		}
		res["message"] = redactSecrets(out.Message)
		res["recovered"] = out.Recovered
		if out.RecoveryError != "" {
			res["recovery_error"] = redactSecrets(out.RecoveryError)
		}
	}
	writeJSON(w, status, res)
}

// GET /api/v1/plugins
func (s *Server) handlePlugins(w http.ResponseWriter, r *http.Request) {
	data, err := s.opsJSONRaw([]string{"config", "plugins", "--json"})
	if err != nil {
		writeJSON(w, 500, map[string]any{"success": false, "message": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"success": true, "data": data})
}

// POST /api/v1/config/apply
// apply 只写 driver 投影；随后 **service start** 真正拉起隧道。
func (s *Server) handleConfigApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]any{"success": false, "message": "POST only"})
		return
	}
	if s.Ops == nil {
		writeJSON(w, 500, map[string]any{"success": false, "message": "Ops 未注入"})
		return
	}
	var body struct {
		Start *bool `json:"start"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	start := true
	if body.Start != nil {
		start = *body.Start
	}

	out := s.nodeOperations().Apply(start)
	ok := out.Stage == "applied" || out.Stage == "started"
	status := 200
	payload := map[string]any{"success": ok, "steps": out.Steps}
	if out.Stage != "apply" {
		payload["data"] = out.Applied
	}
	if ok || out.Stage == "routes" {
		started := ""
		if out.Stage != "applied" {
			started = fmt.Sprintf("%v", out.Started)
		}
		payload["started"] = started
	}
	if !ok {
		status = 500
		payload["message"] = redactSecrets(out.Message)
	}
	writeJSON(w, status, payload)
}

// markTunnelWant 记录用户意图（启动/停止），供 mynetd 开机恢复。
func markTunnelWant(on bool) {
	markTunnelWantDriver(on, "gnb")
}

// markTunnelWantDriver 意图写入统一走 shared/tunnelstate（与执行器
// `mynet service start|stop` 同一读写口，B2：localapi 不自管状态文件）。
func markTunnelWantDriver(on bool, driver string) {
	if driver != "wireguard" {
		driver = "gnb"
	}
	_ = tunnelstate.MarkWant(on, driver)
}

// prepare is a thin structured wrapper: key sync and pull stay in the executor.
// Unlike the generic command endpoint, it checks JSON business errors too.
func (s *Server) handleConfigPrepare(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]any{"success": false, "message": "POST only"})
		return
	}
	out := s.nodeOperations().Prepare()
	if out.Stage != "" {
		writeJSON(w, 502, map[string]any{"success": false, "stage": out.Stage, "message": redactSecrets(out.Message)})
		return
	}
	writeJSON(w, 200, map[string]any{"success": true})
}

// GET/PUT /api/v1/config/gateway — 经执行器 `mynet config gateway` 读写本机网关域名。
func (s *Server) handleConfigGateway(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		data, err := s.opsJSON([]string{"config", "gateway", "--json"})
		if err != nil {
			writeJSON(w, 500, map[string]any{"success": false, "message": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"success": true, "data": data})
		return
	}
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]any{"success": false, "message": "GET|PUT|POST only"})
		return
	}
	var body struct {
		Gateway  string `json:"gateway"`
		Manifest string `json:"endpoint_manifest"`
		Host     string `json:"host"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, 400, map[string]any{"success": false, "message": "bad json"})
		return
	}
	raw := strings.TrimSpace(body.Gateway)
	if raw == "" {
		raw = strings.TrimSpace(body.Host)
	}
	if raw == "" {
		writeJSON(w, 400, map[string]any{"success": false, "message": "网关域名不能为空"})
		return
	}
	if body.Manifest != "" {
		if err := utils.ImportGatewayPolicy(body.Manifest, raw); err != nil {
			writeJSON(w, 400, map[string]any{"success": false, "message": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"success": true, "data": utils.GatewayConfigSnapshot()})
		return
	}
	data, err := s.opsJSON([]string{"config", "gateway", "--set", raw, "--json"})
	if err != nil {
		writeJSON(w, 400, map[string]any{"success": false, "message": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"success": true, "message": "网关域名已保存", "data": data})
}
