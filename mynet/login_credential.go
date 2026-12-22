package mynet

import (
	"encoding/json"
	"fmt"
)

// loginCredential 用 email/password 登录并把会话写进 credential.json（0600）。
//
// 这是 `mynet auth login` 与终端向导 `mynet onboard` 共用的唯一登录路径：
// 两份登录实现迟早会分叉（一份带 device_fingerprint、一份忘了 refresh_token）。
// tenant 非空时随登录请求带 X-Tenant-ID（S2 显式租户）。
//
// 口令只进请求体：不经 argv、不落日志。
func loginCredential(email, password, tenant string) (*Credential, error) {
	c := newBackClient("")
	c.tenant = tenant // S2 显式租户：登录请求随 X-Tenant-ID 上行（框架 3.10 缺则 403）
	raw, code, err := c.doJSON("POST", "/api/v1/auth/login", map[string]string{
		"email":    email,
		"password": password,
		// Token Binding：登录时声明设备指纹，后端与 token 绑定（integration-plan §14.4）
		"device_fingerprint": DeviceFingerprint(),
	})
	if err != nil {
		return nil, fmt.Errorf("登录失败（HTTP %d）: %v", code, err)
	}

	// 响应形状：{success, data:{user:{user_id,name,email}, tenant_id, auth_token}}
	var env struct {
		Success bool `json:"success"`
		Data    struct {
			User struct {
				UserID interface{} `json:"user_id"`
				Name   string      `json:"name"`
				Email  string      `json:"email"`
			} `json:"user"`
			TenantID  interface{} `json:"tenant_id"`
			AuthToken string      `json:"auth_token"`
			// 后端侧建成真会话后才有这三项（mynet_api f60cf1c）
			RefreshToken       string `json:"refresh_token"`
			AuthTokenExpiresIn int    `json:"auth_token_expires_in"`
			RefreshExpiresIn   int    `json:"refresh_token_expires_in"`
		} `json:"data"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("解析登录响应失败: %v", err)
	}
	if !env.Success || env.Data.AuthToken == "" {
		return nil, fmt.Errorf("登录未成功: %s", env.Message)
	}

	cred := &Credential{
		UserID:    anyToStr(env.Data.User.UserID),
		UserEmail: env.Data.User.Email,
		Token:     env.Data.AuthToken,
		// ⚠️ 这三个字段第一版**漏了**，而「几分钟内跑完一条命令」看不出来
		//（30 分钟 access token 够用）。真到「上周 login、今天 nodes」时，
		// 自动续期会拿空 refresh_token 去续 → 死路。
		RefreshToken:      env.Data.RefreshToken,
		AuthExpiresAt:     expiryFrom(env.Data.AuthTokenExpiresIn),
		RefreshExpiresAt:  expiryFrom(env.Data.RefreshExpiresIn),
		MachineID:         machineID(),
		DeviceFingerprint: DeviceFingerprint(),
		TenantID:          anyToStr(env.Data.TenantID),
		CreatedAt:         nowISO(),
	}
	if tenant != "" {
		cred.TenantID = tenant
	}
	// 上游缺陷：UserAuthController 登录响应的 tenant_id 取
	// `$request->attributes->get('tenant_id')`（BuildsUserTokenResponse），
	// 而登录时尚未解析用户租户 → 恒为空。这里登录成功后向
	// `/api/v1/user/tenants/` 回填默认区，避免凭证落空 tenant_id。
	if cred.TenantID == "" {
		if tid := fetchDefaultTenantID(newBackClient(cred.Token)); tid != "" {
			cred.TenantID = tid
		}
	}
	if err := SaveCredential(cred); err != nil {
		return nil, fmt.Errorf("保存凭证失败: %v", err)
	}

	return cred, nil
}
