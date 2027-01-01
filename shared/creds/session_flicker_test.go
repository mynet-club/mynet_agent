package creds

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRefreshDeniedIsSessionScopedAndDoesNotExpireWithBackoff(t *testing.T) {
	m := &SessionManager{}
	current := &Credential{UserID: "u1", TenantID: "t1", Token: "access-old", RefreshToken: "refresh-old"}
	_, err := m.Refresh(context.Background(), RefreshOptions{
		Load:     func() (*Credential, error) { return current, nil },
		Exchange: func(context.Context, *Credential) ([]byte, int, error) { return nil, 401, nil },
	})
	if !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("401 refresh error = %v", err)
	}
	if !m.RefreshDenied("refresh-old") {
		t.Fatal("401 session should be denied")
	}
	if m.RefreshDenied("refresh-other") {
		t.Fatal("denial leaked to another session")
	}
	m.retryAt = time.Now().Add(-time.Second)
	if !m.RefreshDenied("refresh-old") {
		t.Fatal("backoff expiry must not revive rejected session")
	}

	current = &Credential{UserID: "u2", TenantID: "t1", Token: "access-new-account", RefreshToken: "refresh-other"}
	if m.RefreshDenied(current.RefreshToken) {
		t.Fatal("new account/session should remain usable")
	}

	current = &Credential{UserID: "u1", TenantID: "t1", Token: "access-old", RefreshToken: "refresh-old"}
	_, err = m.Refresh(context.Background(), RefreshOptions{
		Load: func() (*Credential, error) { return current, nil },
		Exchange: func(context.Context, *Credential) ([]byte, int, error) {
			return []byte(`{"success":true,"data":{"auth_token":"access-recovered","refresh_token":"refresh-rotated"}}`), 200, nil
		},
		Save: func(next *Credential) error { current = next; return nil },
	})
	if err != nil {
		t.Fatalf("successful recovery: %v", err)
	}
	if m.RefreshDenied("refresh-old") || m.RefreshDenied("refresh-rotated") {
		t.Fatal("successful refresh should clear denial")
	}
}

func TestRefresh429AndNetworkFailureDoNotMarkSessionDenied(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
		err  error
	}{
		{name: "429", code: 429}, {name: "network", err: errors.New("offline")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &SessionManager{}
			c := &Credential{Token: "access", RefreshToken: "refresh"}
			_, _ = m.Refresh(context.Background(), RefreshOptions{
				Load:     func() (*Credential, error) { return c, nil },
				Exchange: func(context.Context, *Credential) ([]byte, int, error) { return nil, tc.code, tc.err },
			})
			if m.RefreshDenied("refresh") {
				t.Fatal("transient failure marked session denied")
			}
		})
	}
}
