package localapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"time"

	"github.com/mynet-club/mynet_agent/shared/utils"
)

// This fixed management endpoint never uses a tenant proxy, local business
// credentials or the relay whitelist. The framework owns Operator login and MFA.
const officialConsole = "https://console.mynet.club/api/v1/console/"

var gatewayTenantID = regexp.MustCompile("^[1-9][0-9]{0,18}$")

type recoveryInput struct {
	Receipts  map[string]string `json:"receipts"`
	Tenant    string            `json:"tenant_id"`
	Email     string            `json:"email"`
	Password  string            `json:"password"`
	Operation string            `json:"operation"`
	Version   int64             `json:"expected_policy_version"`
}
type recoveryState struct {
	Candidate struct {
		Domain string `json:"domain"`
		Status string `json:"status"`
	} `json:"candidate"`
	Tenant  string `json:"target_tenant_id"`
	Status  string `json:"status"`
	Version int64  `json:"policy_version"`
	Domain  string `json:"primary_domain"`
}

func recoveryHandler(transport http.RoundTripper) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		var input recoveryInput
		if r.Method != "POST" || json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&input) != nil || !gatewayTenantID.MatchString(input.Tenant) || input.Email == "" || input.Password == "" ||
			(input.Operation != "status" && input.Operation != "suspend" && input.Operation != "unbind" && input.Operation != "repair") {
			writeJSON(w, 400, map[string]any{"success": false, "message": "请检查管理参数"})
			return
		}
		client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		var token string
		call := func(ctx context.Context, path string, fields map[string]any, out any) bool {
			method := "POST"
			if fields == nil {
				method = "GET"
			}
			var payload []byte
			if fields != nil {
				payload, _ = json.Marshal(fields)
			}
			req, err := http.NewRequestWithContext(ctx, method, officialConsole+path, bytes.NewReader(payload))
			if err != nil {
				return false
			}
			req.Header.Set("Accept", "application/json")
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Tenant-ID", input.Tenant)
			if token != "" {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			resp, err := client.Do(req)
			if err != nil {
				return false
			}
			defer resp.Body.Close()
			if resp.StatusCode != 200 {
				return false
			}
			envelope := struct {
				Success bool `json:"success"`
				Data    any  `json:"data"`
			}{Data: out}
			return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&envelope) == nil && envelope.Success
		}
		var session struct {
			Token string `json:"auth_token"`
		}
		if !call(r.Context(), "auth/login", map[string]any{"email": input.Email, "password": input.Password}, &session) || session.Token == "" {
			writeJSON(w, 403, map[string]any{"success": false, "message": "官方 Console 登录失败，请核对账号和团队权限"})
			return
		}
		token = session.Token
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			call(ctx, "auth/logout", map[string]any{}, nil)
		}()
		var result recoveryState
		path := "gateway/binding"
		var params map[string]any
		if input.Operation != "status" {
			if input.Operation == "repair" {
				var ready recoveryState
				if !call(r.Context(), "gateway/binding/preflight", map[string]any{"receipts": input.Receipts}, &ready) || ready.Version != input.Version || ready.Tenant != input.Tenant || ready.Status != "suspended" {
					writeJSON(w, 409, map[string]any{"success": false, "message": "请重新验证候选域名及服务授权"})
					return
				}
				path += "/activate"
			} else {
				path += "/recover"
			}
			params = map[string]any{"operation": input.Operation, "expected_policy_version": input.Version, "password": input.Password}
		}
		if !call(r.Context(), path, params, &result) || result.Tenant != input.Tenant || result.Version < 1 {
			writeJSON(w, 409, map[string]any{"success": false, "message": "操作未确认，请重新查询状态，核对 租户管理员密码和版本"})
			return
		}
		if input.Operation == "repair" {
			if result.Status != "active" || result.Domain == "" {
				writeJSON(w, 409, map[string]any{"success": false, "message": "请重新查询网关激活状态"})
				return
			}
			if _, err := utils.UpdateGatewayFromInput(result.Domain); err != nil {
				writeJSON(w, 409, map[string]any{"success": false, "message": "网关已激活，请手动设置新域名"})
				return
			}
		}
		writeJSON(w, 200, map[string]any{"success": true, "data": result})
	}
}
