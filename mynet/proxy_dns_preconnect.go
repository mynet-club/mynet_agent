package mynet

// PC dns-hook 多路 DNS 预连接与持久连接池（DoH HTTP/2 复用 + UDP/TCP 截断回退）。
//
// 目标：
//   1. DoH 复用长连接（HTTP/2 + TLS 会话复用），避免每次查询重新 TCP+TLS 握手；
//   2. 启动及规则热更新时后台预热上游 IP 与 DoH 连接，降低首查延迟；
//   3. UDP 应答带 TC（截断）标志时自动回退 DNS-over-TCP，保障大应答稳定性；
//   4. 隧道/网络切换时一键重置空闲连接，避免复用失效网卡句柄。

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type dnsUpstreamTransportPool struct {
	mu        sync.RWMutex
	transport *http.Transport
}

var defaultDNSTransportPool = newDNSUpstreamTransportPool()

func newDNSUpstreamTransportPool() *dnsUpstreamTransportPool {
	return &dnsUpstreamTransportPool{
		transport: buildDoHTransport(),
	}
}

func buildDoHTransport() *http.Transport {
	return &http.Transport{
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   4,
		MaxConnsPerHost:       8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   3 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			h, p, err := net.SplitHostPort(addr)
			if err == nil && net.ParseIP(h) == nil {
				timeout := 2 * time.Second
				if dl, ok := ctx.Deadline(); ok {
					if rem := time.Until(dl); rem > 0 && rem < timeout {
						timeout = rem
					}
				}
				if ip := bootstrapResolveA(h, timeout); ip != "" {
					addr = net.JoinHostPort(ip, p)
				} else {
					return nil, fmt.Errorf("bootstrap failed for %s", h)
				}
			}
			d := &net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}
			return d.DialContext(ctx, network, addr)
		},
	}
}

func (p *dnsUpstreamTransportPool) getTransport() *http.Transport {
	p.mu.RLock()
	tr := p.transport
	p.mu.RUnlock()
	if tr != nil {
		return tr
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.transport == nil {
		p.transport = buildDoHTransport()
	}
	return p.transport
}

// Reset 在隧道或网络接口切换时关闭旧空闲连接并重建传输池。
func (p *dnsUpstreamTransportPool) Reset() {
	p.mu.Lock()
	old := p.transport
	p.transport = buildDoHTransport()
	p.mu.Unlock()
	if old != nil {
		old.CloseIdleConnections()
	}
}

// preconnectDoH 后台预建立 DoH TLS + HTTP/2 连接（发送轻量探活查询，不阻塞主链路）。
func (p *dnsUpstreamTransportPool) preconnectDoH(ctx context.Context, endpoint string) {
	q := buildDNSQueryMsg("example.com")
	if len(q) == 0 {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, endpoint, bytes.NewReader(q))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	client := &http.Client{Transport: p.getTransport(), Timeout: 2500 * time.Millisecond}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
}

// warmDNSHookUpstreams 并发预热上游主机名解析与 DoH 长连接。
func warmDNSHookUpstreams(ctx context.Context, lists ...[]string) {
	seen := map[string]bool{}
	var wg sync.WaitGroup
	for _, list := range lists {
		for _, raw := range list {
			up := strings.TrimSpace(raw)
			if up == "" || seen[up] {
				continue
			}
			seen[up] = true
			if strings.HasPrefix(up, "https://") {
				wg.Add(1)
				go func(ep string) {
					defer wg.Done()
					defaultDNSTransportPool.preconnectDoH(ctx, ep)
				}(up)
				continue
			}
			if net.ParseIP(up) != nil {
				continue
			}
			host := up
			if h, _, err := net.SplitHostPort(up); err == nil {
				host = h
			}
			if net.ParseIP(host) != nil || upstreamIPCacheGet(host) != "" {
				continue
			}
			wg.Add(1)
			go func(h string) {
				defer wg.Done()
				if ip := bootstrapResolveA(h, 3*time.Second); ip != "" {
					hookLogf("upstream %s → %s", h, ip)
				}
			}(host)
		}
	}
	wg.Wait()
}

// exchangeTCP 使用 RFC 1035 §4.2.2 的 2 字节大端长度前缀走 DNS-over-TCP（用于 UDP TC 截断回退）。
func exchangeTCP(addr string, query []byte, deadline time.Time) ([]byte, error) {
	if len(query) > 65535 {
		return nil, fmt.Errorf("DNS TCP query too large: %d", len(query))
	}
	d := net.Dialer{Deadline: deadline}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	framed := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(framed[0:2], uint16(len(query)))
	copy(framed[2:], query)
	if _, err := conn.Write(framed); err != nil {
		return nil, err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(hdr[:]))
	if respLen < 12 || respLen > 65535 {
		return nil, fmt.Errorf("invalid DNS TCP reply length %d", respLen)
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}
