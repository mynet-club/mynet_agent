package localapi

import (
	"github.com/mynet-club/mynet_agent/shared/utils"

	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const desktopPrefix = "/api/v1/auth/desktop/loopback/"

type desktopLogin struct {
	tenant, gateway, ticket, proof string
	expires                        time.Time
	provider, state, handle        string
	callback                       chan string
	done                           context.Context
	stop                           context.CancelFunc
	received, waiting              atomic.Bool
}

var desktopNonce = regexp.MustCompile("^[a-f0-9]{64}$")

const loopback = "127.0.0.1:8096"

func providerState(raw, provider string) string {
	target := map[string]string{"google": "https://accounts.google.com/o/oauth2/v2/auth", "github": "https://github.com/login/oauth/authorize"}[provider]
	if target == "" || !strings.HasPrefix(raw, target+"?") || strings.Contains(raw, "#") {
		return ""
	}
	q, err := url.ParseQuery(strings.TrimPrefix(raw, target+"?"))
	scopes := map[string][]string{
		"google": {"openid", "email", "profile"},
		"github": {"read:user", "user:email"},
	}[provider]
	if err != nil || !desktopNonce.MatchString(q.Get("state")) || q.Get("redirect_uri") != "http://"+loopback+"/oauth/"+provider+"/callback" ||
		q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" ||
		q.Get("client_id") == "" || !oauthScopeHasAll(q.Get("scope"), scopes) {
		return ""
	}
	for _, values := range q {
		if len(values) != 1 {
			return ""
		}
	}
	return q.Get("state")
}

func oauthScopeHasAll(scope string, want []string) bool {
	got := strings.Fields(scope)
	for _, w := range want {
		found := false
		for _, g := range got {
			if g == w {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// No browser cookies or GUI credentials are needed on the cross-site redirect.
// Only an active local request can exchange the code and persist a session.
func (s *Server) desktopCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || !net.ParseIP(peer).IsLoopback() || r.Host != loopback || r.Method != "GET" {
		http.Error(w, "无效的本地请求", 403)
		return
	}
	if r.URL.Path == "/oauth/received" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("已收到授权响应，请返回 MyNet 查看登录结果。可以关闭此页面。"))
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	v, ok := s.desktopLogins.Load(q.Get("state"))
	if err != nil || !ok || len(q["state"]) != 1 || len(q["code"])+len(q["error"]) != 1 || (q.Get("code") == "" && q.Get("error") == "") || len(q.Get("code")) > 4096 {
		http.Error(w, "授权已失效，请重新登录", 400)
		return
	}
	l := v.(*desktopLogin)
	if l.done.Err() != nil || r.URL.Path != "/oauth/"+l.provider+"/callback" || !l.received.CompareAndSwap(false, true) {
		http.Error(w, "授权已失效，请重新登录", 410)
		return
	}
	l.callback <- q.Get("code")
	w.Header().Set("Location", "/oauth/received")
	w.WriteHeader(303)
}

type desktopResponse struct {
	Providers []string        `json:"providers"`
	Ticket    string          `json:"ticket"`
	Proof     string          `json:"proof"`
	Expires   int             `json:"expires_in"`
	URL       string          `json:"authorize_url"`
	Status    string          `json:"status"`
	Message   string          `json:"message"`
	Session   json.RawMessage `json:"session"`
}

func (l *desktopLogin) send(ctx context.Context, action, value, fp string) (desktopResponse, int, int) {
	var result desktopResponse
	var body []byte
	method := http.MethodPost
	switch action {
	case "providers":
		method = http.MethodGet
	case "start":
		body, _ = json.Marshal(map[string]string{"provider": value})
	case "complete":
		body, _ = json.Marshal(map[string]string{"ticket": l.ticket, "proof": l.proof, "state": l.state, "code": value})
	case "cancel":
		body, _ = json.Marshal(map[string]string{"ticket": l.ticket, "proof": l.proof})
	default:
		return result, 400, 0
	}
	req, err := wizardRelayRequest(ctx, l.gateway, method, desktopPrefix+action, body, l.tenant)
	if err != nil {
		return result, 502, 0
	}
	if action == "complete" && fp != "" {
		req.Header.Set("X-Device-Fingerprint", fp)
	}
	client := http.Client{Timeout: relayTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := utils.GatewayDo(&client, req)
	if err != nil {
		return result, 502, 0
	}
	defer resp.Body.Close()
	if resp.StatusCode == 429 {
		seconds, err := strconv.Atoi(resp.Header.Get("Retry-After"))
		if err != nil || seconds < 2 {
			seconds = 2
		}
		return result, 429, seconds
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil && resp.StatusCode < 400 {
		return desktopResponse{}, 502, 0
	}
	return result, resp.StatusCode, 0
}

// Only the daemon retains proof. Completion and cancellation always use the original gateway and tenant.
func (s *Server) handleDesktopOAuth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	fail := func(code int, msg string) { writeJSON(w, code, map[string]any{"success": false, "message": msg}) }
	ok := func(data any) { writeJSON(w, 200, map[string]any{"success": true, "data": data}) }
	if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+loopback && origin != "http://localhost:8096" {
		fail(403, "仅允许本机来源")
		return
	}
	if r.Method != http.MethodPost {
		fail(405, "POST only")
		return
	}
	var in struct {
		Tenant   string `json:"tenant_id"`
		Provider string `json:"provider"`
		Handle   string `json:"handle"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&in) != nil {
		fail(400, "请求无效")
		return
	}
	action := strings.TrimPrefix(r.URL.Path, "/api/v1/wizard/oauth/loopback/")
	var login *desktopLogin
	if action == "providers" || action == "start" {
		id, err := strconv.ParseUint(in.Tenant, 10, 63)
		if err != nil || id == 0 || strconv.FormatUint(id, 10) != in.Tenant || action == "start" && (in.Provider != "google" && in.Provider != "github") {
			fail(400, "网络区或登录方式无效")
			return
		}
		login = &desktopLogin{provider: in.Provider, tenant: in.Tenant, gateway: firstGateway(), expires: time.Now().Add(180 * time.Second)}
		u, err := url.Parse(login.gateway)
		if err != nil || u.Hostname() == "" || u.Scheme != "https" && u.Hostname() != "127.0.0.1" {
			fail(502, "请使用 HTTPS 网关")
			return
		}
	} else {
		state, _, _ := strings.Cut(in.Handle, ".")
		item, found := s.desktopLogins.Load(state)
		if !found || item.(*desktopLogin).handle != in.Handle {
			fail(410, "登录已失效，请重新登录")
			return
		}
		login = item.(*desktopLogin)
	}
	ctx, cancel := context.WithDeadline(r.Context(), login.expires)
	defer cancel()
	value := in.Provider
	if action == "cancel" {
		if !s.desktopLogins.CompareAndDelete(login.state, login) {
			fail(410, "登录已失效")
			return
		}
		login.stop()
	}
	if action == "wait" {
		if !login.waiting.CompareAndSwap(false, true) {
			fail(409, "已在等待授权")
			return
		}
		defer s.desktopLogins.CompareAndDelete(login.state, login)
		defer login.stop()
		defer context.AfterFunc(login.done, cancel)()
		select {
		case <-ctx.Done():
			// The GUI cancels its wait by aborting this request. It may not get a
			// chance to send the explicit cancel request before the record below
			// is dropped, so revoke the cloud ticket using an independent context.
			// Timeout is harmless here: the server already expires the ticket.
			if login.done.Err() == nil {
				cancelCtx, cancelCloud := context.WithTimeout(context.Background(), 5*time.Second)
				login.send(cancelCtx, "cancel", "", "")
				cancelCloud()
			}
			fail(410, "登录已取消或超时")
			return
		case value = <-login.callback:
		}
		action = "complete"
		if value == "" {
			login.send(ctx, "cancel", "", "")
			fail(403, "授权已取消")
			return
		}
	}
	out, status, retry := login.send(ctx, action, value, s.fingerprint())
	if status == 429 {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		fail(429, "请求过于频繁，请稍后再试")
		return
	}
	if status < 200 || status >= 300 {
		if status < 400 || status > 599 {
			status = 502
		}
		msg := "授权失败，请重新登录"
		switch out.Message {
		case "mfa_required":
			msg = "账号需要二次验证，请使用原登录方式"
		case "account_binding_required":
			msg = "需要先通过原账号确认绑定"
		case "oauth_denied":
			msg = "授权已取消或被拒绝"
		}
		fail(status, msg)
		return
	}
	switch action {
	case "providers":
		if status != http.StatusOK {
			fail(502, "授权响应无效")
			return
		}
		providers := []string{}
		for _, p := range out.Providers {
			if p == "google" || p == "github" {
				providers = append(providers, p)
			}
		}
		ok(map[string]any{"providers": providers})
	case "start":
		login.state = providerState(out.URL, in.Provider)
		if status != 201 || login.state == "" || out.Expires != 180 || !desktopNonce.MatchString(out.Ticket) || !desktopNonce.MatchString(out.Proof) {
			fail(502, "授权响应无效")
			return
		}
		login.ticket, login.proof = out.Ticket, out.Proof
		login.handle = login.state + "." + newToken()
		login.callback = make(chan string, 1)
		login.done, login.stop = context.WithDeadline(context.Background(), login.expires)
		if _, loaded := s.desktopLogins.LoadOrStore(login.state, login); loaded {
			login.stop()
			fail(409, "授权冲突")
			return
		}
		context.AfterFunc(login.done, func() { s.desktopLogins.CompareAndDelete(login.state, login) })
		ok(map[string]string{"handle": login.handle, "authorize_url": out.URL})
	case "cancel":
		if status != http.StatusOK || out.Status != "cancelled" {
			fail(502, "无法确认取消")
			return
		}
		ok(map[string]string{"status": "cancelled"})
	case "complete":
		if status != http.StatusOK || out.Status != "completed" || len(out.Session) == 0 || ctx.Err() != nil || login.done.Err() != nil || !s.desktopLogins.CompareAndDelete(login.state, login) {
			fail(502, "登录会话无效")
			return
		}

		payload, _ := json.Marshal(map[string]any{"success": true, "data": out.Session})
		s.finishWizardLogin(w, payload, status, login.tenant)
	}
}
