package creds

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrNotLoggedIn      = errors.New("not logged in")
	ErrPermissionDenied = errors.New("credential permission denied")
	ErrSessionExpired   = errors.New("session refresh failed")
	ErrPersistFailed    = errors.New("credential persist failed")
	ErrAccountChanged   = errors.New("credential account or tenant changed")
)

// LoadCredentialStatus 读取本机凭证并区分未登录、权限不足与损坏。
func LoadCredentialStatus() (*Credential, string, error) {
	path := credentialPath()
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsPermission(err) {
			return nil, path, fmt.Errorf("%w: %s: %v", ErrPermissionDenied, path, err)
		}
		if os.IsNotExist(err) {
			return nil, path, fmt.Errorf("%w: 无 credential.json", ErrNotLoggedIn)
		}
		return nil, path, fmt.Errorf("读取凭证失败: %w", err)
	}
	var c Credential
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, path, fmt.Errorf("凭证损坏: %w", err)
	}
	if strings.TrimSpace(c.Token) == "" {
		return nil, path, fmt.Errorf("%w: token 为空", ErrNotLoggedIn)
	}
	return &c, path, nil
}

// DecodeRefreshResponse 统一解析 /api/v1/auth/refresh-token 响应并构造轮转后的新凭证。
func DecodeRefreshResponse(raw []byte, cur *Credential, machine, fingerprint func() string) (*Credential, error) {
	if cur == nil {
		return nil, ErrNotLoggedIn
	}
	var env struct {
		Success bool `json:"success"`
		Data    struct {
			AuthToken        string `json:"auth_token"`
			RefreshToken     string `json:"refresh_token"`
			AuthExpiresIn    int    `json:"auth_token_expires_in"`
			RefreshExpiresIn int    `json:"refresh_token_expires_in"`
		} `json:"data"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || !env.Success || strings.TrimSpace(env.Data.AuthToken) == "" {
		msg := strings.TrimSpace(env.Message)
		if msg == "" {
			msg = "续期响应异常"
		}
		return nil, fmt.Errorf("%w: %s", ErrSessionExpired, msg)
	}

	nextRefresh := strings.TrimSpace(env.Data.RefreshToken)
	if nextRefresh == "" {
		nextRefresh = cur.RefreshToken
	}
	nextAuthExp := cur.AuthExpiresAt
	if env.Data.AuthExpiresIn > 0 {
		nextAuthExp = expiryFromSecs(env.Data.AuthExpiresIn)
	}
	nextRefExp := cur.RefreshExpiresAt
	if env.Data.RefreshExpiresIn > 0 {
		nextRefExp = expiryFromSecs(env.Data.RefreshExpiresIn)
	}
	mid := cur.MachineID
	if machine != nil {
		if m := strings.TrimSpace(machine()); m != "" {
			mid = m
		}
	}
	fp := cur.DeviceFingerprint
	if fingerprint != nil {
		if f := strings.TrimSpace(fingerprint()); f != "" {
			fp = f
		}
	}
	return &Credential{
		UserID:            cur.UserID,
		UserEmail:         cur.UserEmail,
		Token:             strings.TrimSpace(env.Data.AuthToken),
		RefreshToken:      nextRefresh,
		MachineID:         mid,
		DeviceFingerprint: fp,
		TenantID:          cur.TenantID,
		CreatedAt:         NowISO(),
		AuthExpiresAt:     nextAuthExp,
		RefreshExpiresAt:  nextRefExp,
	}, nil
}

// SameAccount 检查两个凭证是否属于同一账号与租户。
func SameAccount(a, b *Credential) bool {
	if a == nil || b == nil {
		return false
	}
	return a.UserID == b.UserID && a.TenantID == b.TenantID
}

// RefreshExchangeFunc 由调用方提供传输实现（CLI relay / LocalAPI relay / 测试桩）。
type RefreshExchangeFunc func(ctx context.Context, cur *Credential) (raw []byte, code int, err error)

// SessionManager 统一协调账号会话并发刷新、令牌轮转与强制持久化。
type SessionManager struct {
	mu sync.Mutex
	// A rejected rotation otherwise serializes every waiting request into another
	// cloud call. Only cache a digest, never the credential or response body.
	rejected       [sha256.Size]byte
	retryAt        time.Time
	rejectedStatus int
	// Wizard reads must not block on a network exchange under mu.
	denied atomic.Pointer[[sha256.Size]byte]
}

var defaultSessionManager SessionManager

// DefaultSessionManager 返回进程级默认会话管理器（CLI 与无自定义锁场景复用）。
func DefaultSessionManager() *SessionManager {
	return &defaultSessionManager
}

// RefreshDenied reports a definitive refresh 401 for this session only.
// Expiry of the retry backoff is not evidence that the session recovered.
func (m *SessionManager) RefreshDenied(refreshToken string) bool {
	denied := m.denied.Load()
	return denied != nil && refreshToken != "" && *denied == sha256.Sum256([]byte(refreshToken))
}

// RefreshOptions 描述一次单飞续期所需的加载、交换与持久化钩子。
type RefreshOptions struct {
	FailedToken    string
	CheckIdentity  bool
	ExpectedUser   string
	ExpectedTenant string
	Load           func() (*Credential, error)
	BeforeSave     func() error
	Save           func(*Credential) error
	Exchange       RefreshExchangeFunc
	MachineID      func() string
	Fingerprint    func() string
}

// Refresh 单飞执行令牌续期与轮转：
//  1. 若其他并发请求已完成刷新并落盘（token 已变化），校验账号/租户一致后直接复用；
//  2. 若轮转成功但持久化失败，返回 ErrPersistFailed，绝不静默吞错导致后续撞重用检测；
//  3. 若账号或租户在刷新前已切换，返回 ErrAccountChanged，禁止跨账号重放。
func (m *SessionManager) Refresh(ctx context.Context, opts RefreshOptions) (*Credential, error) {
	if opts.Exchange == nil {
		return nil, fmt.Errorf("%w: missing refresh exchange", ErrSessionExpired)
	}
	load := opts.Load
	if load == nil {
		load = func() (*Credential, error) {
			c, _, err := LoadCredentialStatus()
			return c, err
		}
	}
	machine := opts.MachineID
	if machine == nil {
		machine = MachineID
	}
	fp := opts.Fingerprint
	if fp == nil {
		fp = DeviceFingerprint
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if opts.Load == nil {
		unlock, err := lockCredential(".credential.refresh.lock")
		if err != nil {
			return nil, fmt.Errorf("credential refresh lock: %w", err)
		}
		defer unlock()
	}
	cur, err := load()
	if err != nil {
		return nil, err
	}
	if cur == nil || strings.TrimSpace(cur.Token) == "" {
		return nil, ErrNotLoggedIn
	}
	if (opts.CheckIdentity || opts.ExpectedUser != "") && cur.UserID != opts.ExpectedUser {
		return nil, ErrAccountChanged
	}
	if (opts.CheckIdentity || opts.ExpectedTenant != "") && cur.TenantID != opts.ExpectedTenant {
		return nil, ErrAccountChanged
	}
	// 其他并发请求已经完成续期并落盘，直接复用最新凭证。
	if opts.FailedToken != "" && cur.Token != opts.FailedToken {
		return cur, nil
	}
	if strings.TrimSpace(cur.RefreshToken) == "" {
		return nil, fmt.Errorf("%w: 缺少 refresh_token", ErrSessionExpired)
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key := sha256.Sum256([]byte(cur.RefreshToken))
	if key == m.rejected && time.Now().Before(m.retryAt) {
		return nil, fmt.Errorf("%w: HTTP %d", ErrSessionExpired, m.rejectedStatus)
	}
	previous := *cur
	raw, code, err := opts.Exchange(ctx, cur)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSessionExpired, err)
	}
	if code < 200 || code >= 300 {
		if code == 401 {
			m.denied.Store(&key)
		}
		if code == 401 || code == 429 {
			m.rejected, m.retryAt, m.rejectedStatus = key, time.Now().Add(time.Minute), code
		}
		return nil, fmt.Errorf("%w: HTTP %d", ErrSessionExpired, code)
	}
	updated, err := DecodeRefreshResponse(raw, cur, machine, fp)
	if err != nil {
		return nil, err
	}
	if opts.BeforeSave != nil {
		if err := opts.BeforeSave(); err != nil {
			return nil, err
		}
	}
	latest, err := load()
	if err != nil || latest == nil || *latest != previous {
		return nil, ErrAccountChanged
	}
	if opts.Save != nil {
		err = opts.Save(updated)
	} else {
		err = saveCredential(&previous, updated)
	}
	if errors.Is(err, ErrAccountChanged) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("%w: 续期成功但落盘失败（下次会撞重用检测）: %v", ErrPersistFailed, err)
	}
	m.denied.Store(nil)
	return updated, nil
}
