package localapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/shared/utils"
)

const desktopPrefix = "/api/v1/auth/desktop/"

type desktopLogin struct {
	tenant, gateway, ticket, proof string
	expires                        time.Time
}

var desktopNonce = regexp.MustCompile("^[a-f0-9]{64}$")
var desktopDigits = regexp.MustCompile("^[0-9]{6}$")

// Authorization is a browser navigation, never an alternative API transport.
// Only the official API sibling of the product gateway can host that page.
func trustedDesktopURL(raw, ticket string) bool {
	gw, err := url.Parse(utils.DefaultGateway)
	if err != nil || !strings.HasPrefix(gw.Hostname(), "gw.") {
		return false
	}
	host := "api." + strings.TrimPrefix(gw.Hostname(), "gw.")
	return desktopNonce.MatchString(ticket) && raw == "https://"+host+desktopPrefix+"authorize/"+ticket
}

type desktopResponse struct {
	Providers []string        `json:"providers"`
	Ticket    string          `json:"ticket"`
	Proof     string          `json:"proof"`
	Digits    string          `json:"digits"`
	URL       string          `json:"authorize_url"`
	Status    string          `json:"status"`
	Message   string          `json:"message"`
	Session   json.RawMessage `json:"session"`
}

func (l desktopLogin) send(ctx context.Context, action, provider, fp string) (desktopResponse, int, int) {
	var result desktopResponse
	var body []byte
	method := http.MethodPost
	switch action {
	case "providers":
		method = http.MethodGet
	case "start":
		body, _ = json.Marshal(map[string]string{"provider": provider})
	case "poll", "cancel":
		body, _ = json.Marshal(map[string]string{"ticket": l.ticket, "proof": l.proof})
	default:
		return result, 400, 0
	}
	req, err := wizardRelayRequest(ctx, l.gateway, method, desktopPrefix+action, body, l.tenant)
	if err != nil {
		return result, 502, 0
	}
	if action == "poll" && fp != "" {
		req.Header.Set("X-Device-Fingerprint", fp)
	}
	client := http.Client{Timeout: relayTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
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

// Only the daemon retains proof. Poll and cancel always use the original gateway and tenant.
func (s *Server) handleDesktopOAuth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	fail := func(code int, msg string) { writeJSON(w, code, map[string]any{"success": false, "message": msg}) }
	ok := func(data any) { writeJSON(w, 200, map[string]any{"success": true, "data": data}) }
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
	action := strings.TrimPrefix(r.URL.Path, "/api/v1/wizard/oauth/")
	var login desktopLogin
	if action == "providers" || action == "start" {
		id, err := strconv.ParseUint(in.Tenant, 10, 63)
		if err != nil || id == 0 || strconv.FormatUint(id, 10) != in.Tenant || action == "start" && (in.Provider != "google" && in.Provider != "github") {
			fail(400, "网络区或登录方式无效")
			return
		}
		login = desktopLogin{tenant: in.Tenant, gateway: firstGateway(), expires: time.Now().Add(180 * time.Second)}
		u, err := url.Parse(login.gateway)
		if err != nil || u.Hostname() == "" || u.Scheme != "https" && u.Hostname() != "127.0.0.1" {
			fail(502, "请使用 HTTPS 网关")
			return
		}
	} else {
		item, found := s.desktopLogins.Load(in.Handle)
		if !found {
			fail(410, "登录已失效，请重新登录")
			return
		}
		login = item.(desktopLogin)
	}
	ctx, cancel := context.WithDeadline(r.Context(), login.expires)
	defer cancel()
	out, status, retry := login.send(ctx, action, in.Provider, s.fingerprint())
	if status == 429 {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		fail(429, "请求过于频繁，请稍后再试")
		return
	}
	if status < 200 || status >= 300 {
		if status == 403 || status == 409 || status == 410 {
			s.desktopLogins.Delete(in.Handle)
		}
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
		providers := []string{}
		for _, p := range out.Providers {
			if p == "google" || p == "github" {
				providers = append(providers, p)
			}
		}
		ok(map[string]any{"providers": providers})
	case "start":
		if status != 201 || !trustedDesktopURL(out.URL, out.Ticket) || !desktopNonce.MatchString(out.Proof) || !desktopDigits.MatchString(out.Digits) {
			fail(502, "授权响应无效")
			return
		}
		login.ticket, login.proof = out.Ticket, out.Proof
		handle := newToken()
		s.desktopLogins.Store(handle, login)
		time.AfterFunc(time.Until(login.expires), func() { s.desktopLogins.Delete(handle) })
		ok(map[string]string{"handle": handle, "authorize_url": out.URL, "digits": out.Digits})
	case "cancel":
		s.desktopLogins.Delete(in.Handle)
		if out.Status != "cancelled" {
			fail(502, "无法确认取消")
			return
		}
		ok(map[string]string{"status": "cancelled"})
	case "poll":
		if out.Status == "pending" {
			ok(map[string]string{"status": "pending"})
			return
		}
		if out.Status != "completed" || len(out.Session) == 0 || ctx.Err() != nil {
			fail(502, "登录会话无效")
			return
		}
		s.desktopLogins.Delete(in.Handle)
		payload, _ := json.Marshal(map[string]any{"success": true, "data": out.Session})
		s.finishWizardLogin(w, payload, status, login.tenant)
	}
}
