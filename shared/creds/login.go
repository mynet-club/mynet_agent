package creds

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// DecodeLogin preserves decimal IDs. The second return value is the display
// name on success or the API's rejection message when no session was issued.
// OAuth exchanges require the expected tenant and a renewable session.
func DecodeLogin(raw []byte, code int, expectedTenant string, machine, fingerprint func() string) (*Credential, string, error) {
	var env struct {
		Success bool `json:"success"`
		Data    struct {
			User struct {
				UserID interface{} `json:"user_id"`
				Name   string      `json:"name"`
				Email  string      `json:"email"`
			} `json:"user"`
			TenantID           interface{} `json:"tenant_id"`
			AuthToken          string      `json:"auth_token"`
			RefreshToken       string      `json:"refresh_token"`
			AuthTokenExpiresIn int         `json:"auth_token_expires_in"`
			RefreshExpiresIn   int         `json:"refresh_token_expires_in"`
		} `json:"data"`
		Message string `json:"message"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&env); err != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, "", fmt.Errorf("登录响应无法解析")
	}
	if !env.Success || env.Data.AuthToken == "" {
		return nil, env.Message, nil
	}
	if expectedTenant != "" && (code != 200 || loginID(env.Data.TenantID) != expectedTenant || env.Data.RefreshToken == "" || loginID(env.Data.User.UserID) == "") {
		return nil, "", fmt.Errorf("登录会话与网络区不匹配")
	}
	sess := Credential{
		UserID:            loginID(env.Data.User.UserID),
		UserEmail:         env.Data.User.Email,
		Token:             env.Data.AuthToken,
		RefreshToken:      env.Data.RefreshToken,
		AuthExpiresAt:     expiryFromSecs(env.Data.AuthTokenExpiresIn),
		RefreshExpiresAt:  expiryFromSecs(env.Data.RefreshExpiresIn),
		TenantID:          loginID(env.Data.TenantID),
		MachineID:         machine(),
		DeviceFingerprint: fingerprint(),
		CreatedAt:         NowISO(),
	}
	return &sess, env.Data.User.Name, nil
}

func loginID(v any) string {
	switch id := v.(type) {
	case string:
		return id
	case json.Number:
		return id.String()
	}
	return ""
}

func expiryFromSecs(seconds int) string {
	if seconds <= 0 {
		return ""
	}
	return time.Now().Add(time.Duration(seconds) * time.Second).Format(time.RFC3339)
}
