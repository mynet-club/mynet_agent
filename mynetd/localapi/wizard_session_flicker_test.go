package localapi

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/creds"
)

func TestWizardStateUsesRefreshDenialForLoggedInDecision(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	if err := os.MkdirAll(filepath.Join(home, "conf"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "conf", "credential.json"), []byte(`{"user_email":"synthetic@example.test","user_id":"u1","tenant_id":"t1","token":"access","refresh_token":"wizard-denied-refresh"}`), 0600); err != nil {
		t.Fatal(err)
	}
	manager := creds.DefaultSessionManager()
	_, err := manager.Refresh(context.Background(), creds.RefreshOptions{
		Load: func() (*creds.Credential, error) {
			return &creds.Credential{Token: "access", RefreshToken: "wizard-denied-refresh"}, nil
		},
		Exchange: func(context.Context, *creds.Credential) ([]byte, int, error) { return nil, 401, nil },
	})
	if err == nil {
		t.Fatal("expected synthetic refresh 401")
	}

	server := newTestServer(t)
	server.Ops = func([]string) (any, error) {
		return map[string]any{"stdout": `{"node_id":"node-1","user_email":"old@example.test"}`}, nil
	}
	state := server.wizardStateData()
	if state["logged_in"] != false {
		t.Fatalf("denied refresh session must report logged_out, got %#v", state["logged_in"])
	}
	identity, _ := state["identity"].(map[string]any)
	if identity["node_id"] != "node-1" || identity["user_email"] != nil || state["user_email"] != nil {
		t.Fatalf("denied session should not expose account fields: %#v", state)
	}
}

func TestWizardStateDoesNotTreatOtherSessionDenialAsLogout(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	if err := os.MkdirAll(filepath.Join(home, "conf"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "conf", "credential.json"), []byte(`{"user_email":"synthetic@example.test","user_id":"u1","tenant_id":"t1","token":"access","refresh_token":"wizard-current-refresh"}`), 0600); err != nil {
		t.Fatal(err)
	}
	manager := creds.DefaultSessionManager()
	_, err := manager.Refresh(context.Background(), creds.RefreshOptions{
		Load: func() (*creds.Credential, error) {
			return &creds.Credential{Token: "access", RefreshToken: "some-other-refresh"}, nil
		},
		Exchange: func(context.Context, *creds.Credential) ([]byte, int, error) { return nil, 401, nil },
	})
	if err == nil {
		t.Fatal("expected synthetic refresh 401")
	}

	state := newTestServer(t).wizardStateData()
	if state["logged_in"] != true {
		t.Fatalf("different denied session must not log out current one: %#v", state["logged_in"])
	}
}
