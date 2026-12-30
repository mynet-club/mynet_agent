package creds

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSessionManagerSingleFlightAndRotation(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	initial := &Credential{
		UserID:       "u-100",
		UserEmail:    "u100@example.invalid",
		TenantID:     "t-1",
		Token:        "tok-old",
		RefreshToken: "ref-1",
	}
	if err := SaveCredential(initial); err != nil {
		t.Fatalf("save initial: %v", err)
	}

	var mgr SessionManager
	var calls atomic.Int32
	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := mgr.Refresh(context.Background(), RefreshOptions{
				FailedToken:    "tok-old",
				ExpectedUser:   "u-100",
				ExpectedTenant: "t-1",
				MachineID:      func() string { return "mid-1" },
				Fingerprint:    func() string { return "fp-1" },
				Exchange: func(_ context.Context, cur *Credential) ([]byte, int, error) {
					calls.Add(1)
					if cur.RefreshToken != "ref-1" {
						return nil, 401, errors.New("reused refresh token")
					}
					return []byte(`{"success":true,"data":{"auth_token":"tok-new","refresh_token":"ref-2","auth_token_expires_in":1800,"refresh_token_expires_in":86400}}`), 200, nil
				},
			})
			if err != nil {
				errs <- err
				return
			}
			if got.Token != "tok-new" || got.RefreshToken != "ref-2" || got.DeviceFingerprint != "fp-1" {
				errs <- errors.New("unexpected refreshed credential")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 single-flight refresh exchange, got %d", calls.Load())
	}
	persisted := LoadCredential()
	if persisted == nil || persisted.Token != "tok-new" || persisted.RefreshToken != "ref-2" {
		t.Fatalf("expected persisted rotated credential, got %+v", persisted)
	}
}

func TestSessionManagerPersistFailureIsNotIgnored(t *testing.T) {
	var mgr SessionManager
	cur := &Credential{
		UserID:       "u-100",
		TenantID:     "t-1",
		Token:        "tok-old",
		RefreshToken: "ref-1",
	}
	_, err := mgr.Refresh(context.Background(), RefreshOptions{
		FailedToken: "tok-old",
		Load:        func() (*Credential, error) { return cur, nil },
		Save:        func(*Credential) error { return errors.New("disk full") },
		MachineID:   func() string { return "mid-1" },
		Fingerprint: func() string { return "fp-1" },
		Exchange: func(_ context.Context, _ *Credential) ([]byte, int, error) {
			return []byte(`{"success":true,"data":{"auth_token":"tok-new","refresh_token":"ref-2","auth_token_expires_in":1800,"refresh_token_expires_in":86400}}`), 200, nil
		},
	})
	if !errors.Is(err, ErrPersistFailed) {
		t.Fatalf("expected ErrPersistFailed, got %v", err)
	}
}

func TestSessionManagerRejectsAccountChange(t *testing.T) {
	var mgr SessionManager
	cur := &Credential{
		UserID:       "u-other",
		TenantID:     "t-2",
		Token:        "tok-other",
		RefreshToken: "ref-other",
	}
	_, err := mgr.Refresh(context.Background(), RefreshOptions{
		FailedToken:    "tok-old",
		ExpectedUser:   "u-100",
		ExpectedTenant: "t-1",
		Load:           func() (*Credential, error) { return cur, nil },
		Exchange: func(_ context.Context, _ *Credential) ([]byte, int, error) {
			t.Fatal("must not call exchange after account switched")
			return nil, 0, nil
		},
	})
	if !errors.Is(err, ErrAccountChanged) {
		t.Fatalf("expected ErrAccountChanged, got %v", err)
	}
}

func TestRotationRejectsLogoutOrReplacement(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	initial := Credential{UserID: "first", TenantID: "one", Token: "fixture", RefreshToken: "fixture"}
	for _, logout := range []bool{false, true} {
		if err := SaveCredential(&initial); err != nil {
			t.Fatal(err)
		}
		_, err := DefaultSessionManager().Refresh(context.Background(), RefreshOptions{
			FailedToken: initial.Token, ExpectedUser: initial.UserID, ExpectedTenant: initial.TenantID,
			MachineID: func() string { return "test" }, Fingerprint: func() string { return "test" },
			Exchange: func(context.Context, *Credential) ([]byte, int, error) {
				if logout {
					if err := RemoveCredential(); err != nil {
						t.Fatal(err)
					}
				} else if err := SaveCredential(&Credential{UserID: "second", Token: "replacement"}); err != nil {
					t.Fatal(err)
				}
				return []byte(`{"success":true,"data":{"auth_token":"new"}}`), 200, nil
			}})
		if !errors.Is(err, ErrAccountChanged) {
			t.Fatalf("expected identity change, got %v", err)
		}
		disk := LoadCredential()
		if logout && disk != nil || !logout && (disk == nil || disk.UserID != "second") {
			t.Fatal("rotation overwrote login state")
		}
	}
}

func TestRejectedRefreshCooldown(t *testing.T) {
	for _, code := range []int{401, 429} {
		var m SessionManager
		c := Credential{Token: "access", RefreshToken: "old"}
		calls := 0
		opts := RefreshOptions{Load: func() (*Credential, error) { return &c, nil }, Exchange: func(context.Context, *Credential) ([]byte, int, error) { calls++; return nil, code, nil }}
		refresh := func() {
			if _, err := m.Refresh(context.Background(), opts); !errors.Is(err, ErrSessionExpired) {
				t.Fatalf("unexpected error %v", err)
			}
		}
		for i := 0; i < 100; i++ {
			refresh()
		}
		if calls != 1 {
			t.Fatalf("HTTP %d: got %d refresh requests", code, calls)
		}
		m.retryAt = m.retryAt.Add(-time.Minute)
		refresh()
		c.RefreshToken = "new"
		refresh()
		if calls != 3 {
			t.Fatalf("expected independent attempts after deadline and rotation, got %d", calls)
		}
	}
}
