// Package nodehttp owns signed relay exchanges for one node generation.
package nodehttp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mynet-club/mynet_agent/shared/logger"
	"github.com/mynet-club/mynet_agent/shared/probe"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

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

func Bases(gateways []string) ([]string, error) {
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

	return bases, nil
}

type Client struct {
	ProbeDir               string
	probe                  sampler
	fast                   probeSync
	activeIdx, clockOffset atomic.Int64
}

type Request struct {
	Node, Method, Path string
	Body, SignedBody   []byte
	Headers            map[string]string
	Sign               func(string, string, string, string) string
	Current            func() bool
}

// Do retries only an explicit timestamp rejection. A signer replacement
// consumes the same retry budget and is decided by the identity owner.
func (c *Client) Do(ctx context.Context, hc *http.Client, bases []string, r Request, allowRetry bool) (code int, hdr http.Header, raw []byte, retried bool, err error) {
	for {
		if ctx.Err() != nil {
			return 0, nil, nil, retried, ctx.Err()
		}
		if !r.Current() {
			return 0, nil, nil, retried, context.Canceled
		}
		code, hdr, raw, err = c.send(ctx, hc, bases, r)
		if err != nil {
			return
		}
		if ctx.Err() != nil {
			return 0, nil, nil, retried, ctx.Err()
		}
		if !r.Current() {
			return 0, nil, nil, retried, context.Canceled
		}
		if retried || !allowRetry || code != http.StatusUnauthorized {
			return
		}
		var auth struct {
			ErrorCode  string `json:"error_code"`
			ServerTime int64  `json:"server_time"`
		}
		if json.Unmarshal(raw, &auth) != nil || auth.ErrorCode != "TIMESTAMP_SKEW" || auth.ServerTime <= 0 {
			return
		}
		c.clockOffset.Store(auth.ServerTime - time.Now().Unix())
		retried = true
	}
}

func (c *Client) send(ctx context.Context, hc *http.Client, bases []string, r Request) (int, http.Header, []byte, error) {
	method, backPath, sendBody, signBody, extraHeaders := r.Method, r.Path, r.Body, r.SignedBody, r.Headers
	ts := fmt.Sprintf("%d", time.Now().Unix()+c.clockOffset.Load())
	heartbeat := method == "POST" && backPath == "/api/v1/node/heartbeat"
	syncing := method == "POST" && backPath == probe.SyncPath
	var seq uint64
	if heartbeat || syncing {
		seq = c.fast.sent.Add(1)
	}
	if heartbeat {
		sendBody, signBody = c.probe.probeDemand(c.ProbeDir, sendBody, signBody, time.Now())
	}
	sig := r.Sign(method, backPath, ts, string(signBody))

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
		if !r.Current() {
			return 0, nil, nil, fmt.Errorf("node signer changed before request")
		}
		idx := (start + attempt) % n
		base := bases[idx]
		if syncing && !c.fast.allowed(base, time.Now()) {
			continue
		}
		target := base + "?path=" + url.QueryEscape(backPath)

		req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(sendBody))
		if err != nil {
			return 0, nil, nil, fmt.Errorf("构造请求: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Node-Id", r.Node)
		if heartbeat && c.ProbeDir != "" {
			req.Header.Set(probe.SyncHeader, "1")
		}
		req.Header.Set("X-Timestamp", ts)
		req.Header.Set("X-Node-Signature", sig)
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}

		resp, err := utils.GatewayDo(hc, req)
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
		if (heartbeat || syncing) && resp.StatusCode/100 == 2 && ctx.Err() == nil && r.Current() {
			if req.URL.Scheme == "https" && resp.TLS != nil && resp.Request != nil && resp.Request.URL.Scheme == "https" && resp.Request.URL.Host == req.URL.Host {
				if syncing {
					if resp.Header.Get(probe.SyncHeader) != "1" || resp.Header.Get(probe.Header) == "" {
						return resp.StatusCode, resp.Header, nil, errUnavailable
					}
					err := c.acceptPolicy(ctx, r, seq, base, false, resp.Header)
					return resp.StatusCode, resp.Header, raw, err
				}
				target := req.URL.Hostname()
				values := resp.Header.Values(probe.TargetHeader)
				if len(values) != 0 {
					target = ""
					if len(values) == 1 && probe.ValidTarget(values[0]) {
						target = values[0]
					}
				}
				ticket := resp.Header.Get("X-MyNet-Probe-Pair")
				if target != "" && !c.probe.native(c.ProbeDir, target, ticket, resp.Header.Get("X-MyNet-Probe-Observation"), r.Current) {
					c.probe.schedule(target, ticket)
				}
				if err := c.acceptPolicy(ctx, r, seq, base, true, resp.Header); err != nil {
					logger.Comp("probe").Warn("策略写入失败", "err", err)
				}
			}
		}
		if attempt > 0 && r.Current() {
			c.activeIdx.Store(int64(idx))
		}
		return resp.StatusCode, resp.Header, raw, nil
	}
	if syncing && lastErr == nil {
		lastErr = errUnavailable
	}
	return 0, nil, nil, lastErr
}
