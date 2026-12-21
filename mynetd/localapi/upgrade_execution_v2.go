package localapi

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/shared/upgradeprotocol"
)

func (s *Server) authorizedUpgradeV2(r *http.Request) bool {
	addr, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || !net.ParseIP(addr).IsLoopback() || !s.checkHost(r) {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "http" || !strings.EqualFold(u.Host, r.Host) {
			return false
		}
	}
	const bearer = "Bearer "
	header := r.Header.Get("Authorization")
	expected := s.UpgradeOperatorToken
	return len(expected) >= 32 && strings.HasPrefix(header, bearer) && subtle.ConstantTimeCompare([]byte(strings.TrimSpace(strings.TrimPrefix(header, bearer))), []byte(expected)) == 1
}

func (s *Server) browserUpgrade(r *http.Request, req upgradeprotocol.ExecuteRequest) bool {
	return s.localUpgradeSession(r, req) && upgradeprotocol.ValidBrowserGrant(s.UpgradeOperatorToken, r.Header.Get("X-MyNet-Upgrade-Grant"), time.Now())
}

// The header requests a native prompt. Only the console user's approval authorizes this plan.
func (s *Server) desktopUpgrade(r *http.Request, req upgradeprotocol.ExecuteRequest) bool {
	if !req.Confirmed || s.DesktopConfirm == nil || s.UpgradePlan == nil || r.Header.Get("X-MyNet-Desktop-Confirm") != "1" || !s.localUpgradeSession(r, req) {
		return false
	}
	v, err := s.UpgradePlan(req.Channel, req.Package)
	if err != nil {
		return false
	}
	b, err := json.Marshal(v)
	var plan struct {
		ID                            string `json:"plan_id"`
		Package                       string `json:"requested_package"`
		Channel, Generation, Strategy string
		Expires                       time.Time `json:"expires_at"`
		Changes                       []struct{ Package, From, To string }
	}
	if err != nil || json.Unmarshal(b, &plan) != nil || plan.ID != req.PlanID || plan.Generation != req.Generation || plan.Channel != req.Channel || plan.Package != req.Package || !time.Now().Before(plan.Expires) || len(plan.Changes) == 0 || (plan.Strategy != "components" && plan.Strategy != "repair") {
		return false
	}
	message := "允许 MyNet 安装 " + plan.Channel + " 更新吗？服务可能短暂重启。"
	for _, c := range plan.Changes {
		message += "\n" + c.Package + "  " + c.From + " → " + c.To
	}
	return s.DesktopConfirm(r.Context(), message) == nil
}

func (s *Server) localUpgradeSession(r *http.Request, req upgradeprotocol.ExecuteRequest) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || !net.ParseIP(host).IsLoopback() || r.Header.Get("Origin") != "http://"+r.Host || r.Header.Get("Authorization") != "" {
		return false
	}
	u := url.URL{Host: r.Host}
	if u.Hostname() != "localhost" && !net.ParseIP(u.Hostname()).IsLoopback() {
		return false
	}
	cookie, err := r.Cookie(AuthCookieName)
	if err != nil || cookie.Value == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(s.Token())) != 1 {
		return false
	}
	return s.UpgradeStatus != nil && req.Channel != "" && req.Channel == s.UpgradeStatus().Channel && req.PlanID != ""
}

func (s *Server) executeUpgradeV2(w http.ResponseWriter, r *http.Request, action string, req upgradeprotocol.ExecuteRequest) {
	if !s.authorizedUpgradeV2(r) && !(action == "run" && (s.browserUpgrade(r, req) || s.desktopUpgrade(r, req))) {
		writeJSON(w, http.StatusForbidden, map[string]any{"success": false, "error": "local upgrade authorization required"})
		return
	}
	if !req.Confirmed {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": "explicit confirmation required"})
		return
	}
	if s.UpgradeExecuteV2 == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"success": false, "error": "updater not configured"})
		return
	}
	result, err := s.UpgradeExecuteV2(r.Context(), action, req)
	writeUpdaterResponse(w, result, err)
}

func (s *Server) handleUpgradeRollbackV2(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "error": "method not allowed"})
		return
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	dec.DisallowUnknownFields()
	var req upgradeprotocol.ExecuteRequest
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": "invalid rollback request"})
		return
	}
	s.executeUpgradeV2(w, r, "rollback", req)
}

func writeUpdaterResponse(w http.ResponseWriter, result any, err error) {
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, http.ErrNotSupported) {
			status = http.StatusNotImplemented
		}
		writeJSON(w, status, map[string]any{"success": false, "error": "updater request failed", "data": result})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": result})
}
