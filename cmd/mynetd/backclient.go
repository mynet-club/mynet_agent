package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mynet-club/mynet_agent/shared/logger"
)

// backClient 节点面 HTTP 客户端：**签名请求经 gateway 的 /v1/relay 到后端**。
//
// ── 为什么走 relay 而不是直连后端 ────────────────────────────────
// 「后端对节点不可达，gateway 是节点面唯一入口」（mynet-overview.md §15）。
// 而 relay 白名单包含 `/api/v1/node` 与 `/api/v1/heartbeat`
// （gateway/relaypolicy/relaypolicy.go:19-20，注释即「含节点自身通道」），
// 且 ReverseProxy 会逐字转发请求头——所以节点面签名请求可以直接复用这条通路，
// 不需要给 gateway 增加新的面。
//
// ── 持续认证自愈能力 ───────────────────────────────────────────
//  1. 多网关故障切换：网络级错误时自动轮换备选 gateway relay；
//  2. 时钟偏差自愈：收到 401 + error_code=TIMESTAMP_SKEW + server_time 时自动校准
//     clockOffset = server_time - local_time 并立即重试一次；
//  3. 密钥热重载：连续 2 次非时钟类 401 时重新读取磁盘节点身份（node_priv / back_pub），
//     同节点换钥仅重试无条件只读请求；跨节点停用客户端并通知宿主。
type backClient struct {
	currentScope func() bool // immutable, installed before publication
	relayBase    string      // 主网关 relay URL（保留字段以兼容既有单测）
	relayBases   []string    // 形如 http://127.0.0.1:8097/v1/relay
	activeIdx    atomic.Int64

	idMu sync.RWMutex
	id   *nodeIdentity

	hc *http.Client

	// clockOffset 服务端时钟偏移（秒 = server_time - local_time），用于无 NTP / 嵌入式时钟漂移自愈。
	clockOffset atomic.Int64

	// authFailStreak 连续非时钟类 401 次数，达到阈值（2）触发磁盘密钥热重载。
	authFailStreak atomic.Int32

	// onReloadIdentity 可选：连续 401 时从磁盘重读最新节点身份。
	onReloadIdentity func() (*nodeIdentity, error)
	// onNodeIDChanged 可选：热重载发现 node_id 变化时的通知回调。
	onNodeIDChanged func(oldID, newID string)
}

// backRequestTimeout 单次节点面请求的超时。
const backRequestTimeout = 20 * time.Second

// parseRelayBase 将单个网关地址转为 relay HTTP 基础 URL。
func parseRelayBase(gatewayWS string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(gatewayWS))
	if err != nil {
		return "", fmt.Errorf("网关地址非法: %w", err)
	}
	if u.Host == "" {
		return "", fmt.Errorf("网关地址缺主机名: %s", gatewayWS)
	}

	scheme := "http"
	switch u.Scheme {
	case "ws":
		scheme = "http"
	case "wss":
		scheme = "https"
	case "http", "https":
		scheme = u.Scheme
	default:
		return "", fmt.Errorf("网关地址 scheme 无法识别: %s", u.Scheme)
	}
	return scheme + "://" + u.Host + "/v1/relay", nil
}

// newBackClient 从单个网关 WS 地址创建节点面客户端。
func newBackClient(gatewayWS string, id *nodeIdentity) (*backClient, error) {
	return newBackClientMulti([]string{gatewayWS}, id)
}

// newBackClientMulti 从多个网关 WS 地址创建支持自动故障切换的节点面客户端。
func newBackClientMulti(gateways []string, id *nodeIdentity) (*backClient, error) {
	var bases []string
	seen := make(map[string]struct{})
	for _, gw := range gateways {
		if strings.TrimSpace(gw) == "" {
			continue
		}
		base, err := parseRelayBase(gw)
		if err != nil {
			if len(gateways) == 1 {
				return nil, err
			}
			continue
		}
		if _, ok := seen[base]; ok {
			continue
		}
		seen[base] = struct{}{}
		bases = append(bases, base)
	}
	if len(bases) == 0 {
		return nil, fmt.Errorf("未提供有效的网关地址")
	}

	return &backClient{
		relayBase:  bases[0],
		relayBases: bases,
		id:         id,
		hc:         &http.Client{Timeout: backRequestTimeout},
	}, nil
}

func (c *backClient) setIdentityReloader(reloader func() (*nodeIdentity, error), onNodeIDChanged func(oldID, newID string)) {
	c.idMu.Lock()
	defer c.idMu.Unlock()
	c.onReloadIdentity = reloader
	c.onNodeIDChanged = onNodeIDChanged
}

func (c *backClient) inScope() bool { return c.currentScope == nil || c.currentScope() }

func (c *backClient) currentIdentity() *nodeIdentity {
	if !c.inScope() {
		return nil
	}
	c.idMu.RLock()
	defer c.idMu.RUnlock()
	return c.id
}

// do 发一个签名请求到后端（经 gateway relay）。返回状态码与响应体。
func (c *backClient) do(ctx context.Context, method, backPath string, body []byte) (int, []byte, error) {
	return c.doSigned(ctx, method, backPath, body, body)
}

// doSigned 与 do 相同，但**签名体与发送体可以不同**。
//
// 只有心跳需要这个：后端的 `NodeHeartbeatAuthMiddleware` 在验签前会把
// `node_monitor` 置 nil 再用 PHP 重编码（`spec/node-keying.md` §4.3 —— 它体量大
// 且不参与签名）。所以签的是不含它的那份、发的是完整的那份。
// 拿完整体去签，两端 sha256(body) 永远不等，症状是清一色 401。
func (c *backClient) doSigned(ctx context.Context, method, backPath string, sendBody, signBody []byte) (int, []byte, error) {
	code, _, raw, err := c.doSignedFull(ctx, method, backPath, sendBody, signBody, nil)
	return code, raw, err
}

// doSignedFull 发送签名请求，内置：
//   - 多网关网络错误故障切换
//   - 401 TIMESTAMP_SKEW 自动时钟偏移校准并重试 1 次
//   - 连续 2 次非时钟 401 热重载密钥，仅对无条件 GET 重试一次
func (c *backClient) doSignedFull(
	ctx context.Context,
	method, backPath string,
	sendBody, signBody []byte,
	extraHeaders map[string]string,
) (int, http.Header, []byte, error) {
	id := c.currentIdentity()
	send := func() (int, http.Header, []byte, error) {
		return c.sendOnceWithFailover(ctx, id, method, backPath, sendBody, signBody, extraHeaders)
	}
	for attempt := 0; ; attempt++ {
		code, hdr, raw, err := send()
		if !c.inScope() || ctx.Err() != nil {
			return 0, nil, nil, context.Canceled
		}
		if err != nil {
			return code, hdr, raw, err
		}
		var authErr struct {
			ErrorCode  string `json:"error_code"`
			ServerTime int64  `json:"server_time"`
		}
		skew := code == http.StatusUnauthorized && json.Unmarshal(raw, &authErr) == nil && authErr.ErrorCode == "TIMESTAMP_SKEW" && authErr.ServerTime > 0
		c.idMu.RLock()
		if c.id != id {
			c.idMu.RUnlock()
			return 0, nil, nil, fmt.Errorf("node signer changed during request")
		}
		reload := false
		switch {
		case code >= 200 && code < 400:
			c.authFailStreak.Store(0)
		case attempt == 0 && skew:
			c.clockOffset.Store(authErr.ServerTime - time.Now().Unix())
		case attempt == 0 && code == http.StatusUnauthorized:
			reload = c.authFailStreak.Add(1) >= 2
		}
		c.idMu.RUnlock()
		if attempt == 0 && skew {
			continue
		}
		if reload {
			next, changed := c.tryReloadIdentity(id)
			if changed {
				// Bundle validators and response ownership are tied to the exact signer.
				if next == nil || method != http.MethodGet || len(sendBody) != 0 || len(extraHeaders) != 0 || ctx.Value(bundleSignerKey{}) != nil {
					return 0, nil, nil, fmt.Errorf("node signer changed before retry")
				}
				id = next
				continue
			}
		}
		return code, hdr, raw, nil
	}
}

// Only rotate a key within the same node. WS, command and heartbeat bindings
// belong to the original node until the daemon validates a fresh binding.
func (c *backClient) tryReloadIdentity(old *nodeIdentity) (*nodeIdentity, bool) {
	c.idMu.RLock()
	load, notify := c.onReloadIdentity, c.onNodeIDChanged
	c.idMu.RUnlock()
	if load == nil {
		return nil, false
	}
	next, err := load()
	if err != nil || next == nil || next.signer == nil {
		logger.Warn("连续 401 后热重载节点身份失败", "err", err)
		return nil, false
	}
	if next.nodeID == old.nodeID && bytes.Equal(old.signer.Shared(), next.signer.Shared()) {
		return nil, false
	}
	c.idMu.Lock()
	if c.id != old {
		c.idMu.Unlock()
		return nil, true
	}
	c.authFailStreak.Store(0)
	if next.nodeID != old.nodeID {
		c.id = nil
		c.idMu.Unlock()
		logger.Warn("节点已变化，停止旧节点通信，需重启 daemon 校验新绑定")
		if notify != nil {
			notify(old.nodeID, next.nodeID)
		}
		return nil, true
	}
	c.id = next
	c.idMu.Unlock()
	logger.Info("热重载节点面密钥成功", "node_id", next.nodeID)
	return next, true
}

func (c *backClient) sendOnceWithFailover(
	ctx context.Context, id *nodeIdentity,
	method, backPath string,
	sendBody, signBody []byte,
	extraHeaders map[string]string,
) (int, http.Header, []byte, error) {
	if expected, ok := ctx.Value(bundleSignerKey{}).(*nodeIdentity); ok && expected != id {
		return 0, nil, nil, fmt.Errorf("bundle signer changed before request")
	}
	if id == nil || id.signer == nil {
		return 0, nil, nil, fmt.Errorf("节点签名身份未就绪")
	}

	ts := fmt.Sprintf("%d", time.Now().Unix()+c.clockOffset.Load())
	sig := id.signer.Sign(method, backPath, ts, string(signBody))

	bases := c.relayBases
	if len(bases) == 0 && strings.TrimSpace(c.relayBase) != "" {
		bases = []string{c.relayBase}
	}
	if len(bases) == 0 {
		return 0, nil, nil, fmt.Errorf("未配置网关 relay 地址")
	}

	n := len(bases)
	start := int(c.activeIdx.Load()) % n
	if start < 0 {
		start = 0
	}

	var lastErr error
	for attempt := 0; attempt < n; attempt++ {
		if c.currentIdentity() != id {
			return 0, nil, nil, fmt.Errorf("node signer changed before request")
		}
		idx := (start + attempt) % n
		base := bases[idx]
		target := base + "?path=" + url.QueryEscape(backPath)

		req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(sendBody))
		if err != nil {
			return 0, nil, nil, fmt.Errorf("构造请求: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Node-Id", id.nodeID)
		req.Header.Set("X-Timestamp", ts)
		req.Header.Set("X-Node-Signature", sig)
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}

		resp, err := c.hc.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("请求 %s %s (%s): %w", method, backPath, base, err)
			if ctx.Err() != nil {
				return 0, nil, nil, lastErr
			}
			continue
		}
		defer resp.Body.Close()

		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
		if len(raw) > 4<<20 {
			return resp.StatusCode, resp.Header, nil, fmt.Errorf("node response exceeds 4 MiB")
		}
		if readErr != nil {
			return resp.StatusCode, resp.Header, nil, fmt.Errorf("读响应: %w", readErr)
		}
		if attempt > 0 {
			c.idMu.RLock()
			if c.id == id {
				c.activeIdx.Store(int64(idx))
			}
			c.idMu.RUnlock()
			logger.Info("节点面 HTTP 已故障切换至备选网关", "relay", base)
		}
		return resp.StatusCode, resp.Header, raw, nil
	}

	return 0, nil, nil, lastErr
}

// reportHeartbeat 上报一次心跳（V4-2）。
//
// sendBody 是完整请求体，signBody 是去掉 node_monitor 的那份 —— 两者的区别
// 见 doSigned 的注释。这里不自己拼 JSON，组装在 heartbeat.go。
func (c *backClient) reportHeartbeat(ctx context.Context, sendBody, signBody []byte) error {
	_, err := c.reportHeartbeatWithObserved(ctx, sendBody, signBody)
	return err
}

// reportHeartbeatWithObserved 上报心跳并提取后端观测到的真实出网 IP（observed_ip）。
func (c *backClient) reportHeartbeatWithObserved(ctx context.Context, sendBody, signBody []byte) (string, error) {
	code, raw, err := c.doSigned(ctx, http.MethodPost, "/api/v1/node/heartbeat", sendBody, signBody)
	if err != nil {
		return "", err
	}
	// 201 也接受：后端现在返 200，但「创建一条心跳记录」语义上是 201，
	// 哪天改了不该让节点侧集体报错。
	if code != http.StatusOK && code != http.StatusCreated {
		return "", fmt.Errorf("心跳上报返回 %d: %s", code, truncateBytes(raw, 300))
	}
	var resp struct {
		ObservedIP string `json:"observed_ip"`
	}
	_ = json.Unmarshal(raw, &resp)
	return strings.TrimSpace(resp.ObservedIP), nil
}

// reportDeviceInfo 节点面开机上报设备信息（PATCH /api/v1/node/deviceinfo，DH+HMAC 签名，
// 不依赖用户 JWT）。返回后端观测到的真实出网 IP。
func (c *backClient) reportDeviceInfo(ctx context.Context, payload map[string]any) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	code, body, err := c.do(ctx, http.MethodPatch, "/api/v1/node/deviceinfo", raw)
	if err != nil {
		return "", err
	}
	if code < 200 || code >= 300 {
		return "", fmt.Errorf("上报 deviceinfo HTTP %d: %s", code, truncateBytes(body, 200))
	}
	var resp struct {
		Data struct {
			PublicIP string `json:"public_ip"`
		} `json:"data"`
	}
	_ = json.Unmarshal(body, &resp)
	return strings.TrimSpace(resp.Data.PublicIP), nil
}

// pendingCommand 是后端 `GET /api/v1/node/commands` 返回的单条命令。
type pendingCommand struct {
	ID          json.Number    `json:"id"`
	Command     string         `json:"command"`
	Params      map[string]any `json:"params"`
	decodeError string
}

// 后端下发前已标记执行中。保留可用 ID，让调度器逐条回报失败并继续拉取。
func (cmd *pendingCommand) UnmarshalJSON(data []byte) error {
	var wire struct {
		ID      json.Number     `json:"id"`
		Command string          `json:"command"`
		Params  json.RawMessage `json:"params"`
	}
	*cmd = pendingCommand{}
	err := json.Unmarshal(data, &wire)
	cmd.ID = wire.ID
	if err != nil || wire.Command == "" {
		cmd.decodeError = "invalid command"
		return nil
	}
	cmd.Command = wire.Command
	if len(wire.Params) == 0 {
		return nil
	}
	// PHP 空关联数组会编码成 []。非空数组不能降级为无参数执行。
	if wire.Params[0] == '[' && len(bytes.TrimSpace(wire.Params[1:len(wire.Params)-1])) == 0 {
		return nil
	}
	if err := json.Unmarshal(wire.Params, &cmd.Params); err != nil {
		cmd.Params = nil
		cmd.decodeError = "invalid command params: expected object"
	}
	return nil
}

type pendingCommandsResponse struct {
	Success  bool             `json:"success"`
	NodeID   json.Number      `json:"node_id"`
	Commands []pendingCommand `json:"commands"`
	Error    string           `json:"error,omitempty"`
}

// pullPendingCommands 拉取待执行命令。
func (c *backClient) pullPendingCommands(ctx context.Context) (*pendingCommandsResponse, error) {
	code, raw, err := c.do(ctx, http.MethodGet, "/api/v1/node/commands", nil)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("拉取待执行命令返回 %d: %s", code, truncateBytes(raw, 200))
	}

	var out pendingCommandsResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("解析待执行命令响应: %w（原文 %s）", err, truncateBytes(raw, 200))
	}
	if !out.Success {
		return nil, fmt.Errorf("后端报告失败: %s", out.Error)
	}
	return &out, nil
}

// bundlePath 是后端下发 BundleEnvelope 的端点（R8 线格式，schema v2）。
const bundlePath = "/api/v1/node/bundle"

// fetchBundle 拉取本节点的配置包。
func (c *backClient) fetchBundle(ctx context.Context, ifNoneMatch string) (code int, etag string, body []byte, err error) {
	var extra map[string]string
	if ifNoneMatch != "" {
		extra = map[string]string{"If-None-Match": ifNoneMatch}
	}
	code, hdr, raw, err := c.doSignedFull(ctx, http.MethodGet, bundlePath, nil, nil, extra)
	if err != nil {
		return 0, "", nil, err
	}
	return code, hdr.Get("ETag"), raw, nil
}

func truncateBytes(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	return string(b[:n]) + "…"
}

// writeProxyConfig 本地 proxy 意图回写云端（T8）。
func (c *backClient) writeProxyConfig(ctx context.Context, policy map[string]any, revision int64) (int64, error) {
	payload := map[string]any{
		"proxy":    policy,
		"revision": revision,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	code, body, err := c.do(ctx, http.MethodPut, "/api/v1/node/proxy", raw)
	if err != nil {
		return 0, err
	}
	if code < 200 || code >= 300 {
		return 0, fmt.Errorf("回写 proxy-config HTTP %d: %s", code, truncateBytes(body, 200))
	}
	var resp struct {
		Data struct {
			Revision int64 `json:"revision"`
		} `json:"data"`
		Revision int64 `json:"revision"`
	}
	_ = json.Unmarshal(body, &resp)
	rev := resp.Data.Revision
	if rev == 0 {
		rev = resp.Revision
	}
	if rev == 0 {
		rev = revision
	}
	return rev, nil
}

// reportShareStatus 节点面上报本机共享文件夹运行状态与好友可见开关（PUT /api/v1/node/share-status）。
func (c *backClient) reportShareStatus(ctx context.Context, running, allowFriends bool, shareName string) error {
	payload := map[string]any{
		"running":       running,
		"allow_friends": allowFriends,
	}
	if strings.TrimSpace(shareName) != "" {
		payload["share_name"] = strings.TrimSpace(shareName)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	code, body, err := c.do(ctx, http.MethodPut, "/api/v1/node/share-status", raw)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("上报 share-status HTTP %d: %s", code, truncateBytes(body, 200))
	}
	return nil
}

// Automatic recovery requires a positive answer, including after a key rotation.
func (c *backClient) bindingMatches(ctx context.Context, machineID string) bool {
	if machineID == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	body, _ := json.Marshal(map[string]any{"check_binding": true, "machine_id": machineID})
	code, raw, err := c.do(ctx, http.MethodPatch, "/api/v1/node/deviceinfo", body)
	return err == nil && bindingConfirmed(code, raw)
}

func bindingConfirmed(code int, raw []byte) bool {
	var reply struct {
		Matches bool `json:"binding_matches"`
	}
	return code == http.StatusOK && json.Unmarshal(raw, &reply) == nil && reply.Matches
}
