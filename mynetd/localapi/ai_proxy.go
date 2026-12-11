package localapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// aiProxyRequest 是本机 BYO AI 代理的请求结构。
//
// 为什么需要本机代理：部分 OpenAI 兼容模型商（或自建网关/内网 Ollama）未开放浏览器 CORS，
// 浏览器直连会被拦截。通过 127.0.0.1:8096/api/v1/ai/proxy 由本机 mynetd 转发，
// 既绕开浏览器 CORS 限制，又保证用户的 API Key 始终留在用户本机、永不经过 MyNet 云端。
type aiProxyRequest struct {
	Endpoint string          `json:"endpoint"`
	APIKey   string          `json:"api_key,omitempty"`
	Body     json.RawMessage `json:"body"`
}

const aiProxyMaxRequestBytes = 4 << 20 // 4 MiB

// validateAIProxyEndpoint 校验 BYO 代理目标地址，防止被滥用为通用 SSRF 代理。
func validateAIProxyEndpoint(raw string) (*url.URL, string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, "endpoint required"
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return nil, "invalid endpoint url"
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return nil, "endpoint scheme must be http or https"
	}

	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil, "invalid endpoint host"
	}
	// 屏蔽云厂商元数据地址，防止 SSRF 探针
	if host == "metadata.google.internal" || host == "metadata" {
		return nil, "forbidden metadata host"
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLinkLocalUnicast() {
		return nil, "forbidden link-local host"
	}

	path := strings.TrimRight(u.Path, "/")
	allowedPath := strings.HasSuffix(path, "/chat/completions") ||
		strings.HasSuffix(path, "/responses") ||
		strings.HasSuffix(path, "/models")
	if !allowedPath {
		return nil, "endpoint path must end with /chat/completions, /responses, or /models"
	}
	return u, ""
}

func (s *Server) handleAIProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "POST only"})
		return
	}
	if ok, retry := s.rateLimiter().Allow("ai_proxy", 30, time.Minute); !ok {
		writeRateLimited(w, retry, "AI 代理请求过于频繁，请稍后再试")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, aiProxyMaxRequestBytes)
	var req aiProxyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "invalid json body"})
		return
	}

	target, errMsg := validateAIProxyEndpoint(req.Endpoint)
	if errMsg != "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": errMsg})
		return
	}
	if len(bytes.TrimSpace(req.Body)) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "body required"})
		return
	}

	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, target.String(), bytes.NewReader(req.Body))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "failed to build upstream request"})
		return
	}
	upReq.Header.Set("Content-Type", "application/json")
	upReq.Header.Set("Accept", "text/event-stream, application/json")
	if key := strings.TrimSpace(req.APIKey); key != "" {
		upReq.Header.Set("Authorization", "Bearer "+key)
	}

	transport := s.AIProxyTransport
	if transport == nil {
		transport = http.DefaultTransport
	}
	client := &http.Client{
		Transport: transport,
		// 流式响应可能持续数分钟；只靠 r.Context() 控制取消，不设总超时中断 SSE。
		Timeout: 0,
	}
	if transport == http.DefaultTransport {
		// 使用带连接超时的传输副本，防止僵死连接挂起
		if dt, ok := http.DefaultTransport.(*http.Transport); ok {
			cp := dt.Clone()
			cp.ResponseHeaderTimeout = 60 * time.Second
			client.Transport = cp
		}
	}

	resp, err := client.Do(upReq)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"success": false,
			"message": "upstream model request failed: " + err.Error(),
		})
		return
	}
	defer resp.Body.Close()

	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/json; charset=utf-8"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(resp.StatusCode)

	flusher, canFlush := w.(http.Flusher)
	buf := make([]byte, 4096)
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				return
			}
			if canFlush {
				flusher.Flush()
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				return
			}
			return
		}
	}
}
