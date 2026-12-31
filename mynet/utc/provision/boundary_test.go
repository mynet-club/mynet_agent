package provision

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestApprovedAdditionsKeepsPolicyBoundaries(t *testing.T) {
	cfg := Topology{
		Node: "101", Transport: "101",
		Peers: []Peer{{Name: "existing", ID: 202}, {Name: "new", ID: 303}},
	}
	active := []Effective{{ID: "101", Enabled: true}, {ID: "202", Enabled: true}, {ID: "303", Enabled: true}}

	got := cfg.ApprovedAdditions([]uint64{202}, active, func(uint64) bool { return false })
	if len(got) != 1 || got[0].ID != 303 {
		t.Fatalf("new effective peer not isolated as addition: %#v", got)
	}

	// Local intent and the cloud's effective state are independent gates.
	if got := cfg.ApprovedAdditions([]uint64{202}, active, func(id uint64) bool { return id == 303 }); got != nil {
		t.Fatalf("explicit local opt-out must leave the whole projection unchanged: %#v", got)
	}
	if got := cfg.ApprovedAdditions([]uint64{202}, active, func(id uint64) bool { return id == 202 }); got != nil {
		t.Fatalf("existing local opt-out must leave the whole projection unchanged: %#v", got)
	}
	cloudDisabled := []Effective{{ID: "101", Enabled: true}, {ID: "202", Enabled: true}, {ID: "303", Enabled: false}}
	if got := cfg.ApprovedAdditions([]uint64{202}, cloudDisabled, func(uint64) bool { return false }); got != nil {
		t.Fatalf("cloud-disabled candidate must not trigger a rewrite: %#v", got)
	}
	cloudDisabledExisting := []Effective{{ID: "101", Enabled: true}, {ID: "202", Enabled: false}, {ID: "303", Enabled: true}}
	if got := cfg.ApprovedAdditions([]uint64{202}, cloudDisabledExisting, func(uint64) bool { return false }); got != nil {
		t.Fatalf("cloud-disabled existing peer must not trigger a rewrite: %#v", got)
	}
}

func TestApprovedAdditionsDoesNotDropExistingPeerMissingFromEffective(t *testing.T) {
	cfg := Topology{Node: "101", Transport: "101", Peers: []Peer{{Name: "old", ID: 202}}}
	got := cfg.ApprovedAdditions([]uint64{202}, []Effective{{ID: "101", Enabled: true}}, func(uint64) bool { return false })
	if got != nil {
		t.Fatalf("missing effective row must preserve the original on state: %#v", got)
	}
}

func TestApprovedAdditionsRejectsInvalidTopology(t *testing.T) {
	base := Topology{Node: "101", Transport: "101", Peers: []Peer{{Name: "existing", ID: 202}, {Name: "new", ID: 303}}}
	active := []Effective{{ID: "101", Enabled: true}, {ID: "202", Enabled: true}, {ID: "303", Enabled: true}}
	tests := []struct {
		name string
		edit func(*Topology)
	}{
		{"incomplete identity", func(c *Topology) { c.Transport = "" }},
		{"self peer", func(c *Topology) { c.Peers = append(c.Peers, Peer{Name: "self", ID: 101}) }},
		{"duplicate peer", func(c *Topology) { c.Peers = append(c.Peers, Peer{Name: "dup", ID: 303}) }},
		{"zero peer", func(c *Topology) { c.Peers = append(c.Peers, Peer{Name: "zero", ID: 0}) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := base
			cfg.Peers = append([]Peer(nil), base.Peers...)
			tt.edit(&cfg)
			if got := cfg.ApprovedAdditions([]uint64{202}, active, func(uint64) bool { return false }); got != nil {
				t.Fatalf("invalid topology must not be projected: %#v", got)
			}
		})
	}
}

func TestPairPendingBackoffHonorsContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls atomic.Int32
	pending := make(chan struct{})
	var pendingOnce sync.Once
	client := Client{
		Context: ctx,
		Node:    "101",
		Current: func() bool { return true },
		Call: func(method, path string, body any) ([]byte, int, error) {
			calls.Add(1)
			pendingOnce.Do(func() { close(pending) })
			return []byte(`{"success":false,"error_code":"UTC_SYNC_PENDING"}`), 503, nil
		},
	}
	done := make(chan error, 1)
	go func() { done <- client.pair("202") }()
	<-pending
	// The call has returned pending. Allow pair() to enter its timed backoff,
	// then cancel well before the one-second retry deadline.
	time.Sleep(50 * time.Millisecond)
	cancel()
	var err error
	select {
	case err = <-done:
	case <-time.After(time.Second):
		t.Fatal("pair retry did not observe context cancellation")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("canceled pending request was retried %d times", got)
	}
}

func TestPairRejectsLateResponseAfterIdentityChanges(t *testing.T) {
	current := true
	client := Client{
		Node:    "101",
		Current: func() bool { return current },
		Call: func(method, path string, body any) ([]byte, int, error) {
			current = false
			bodyBytes, _ := json.Marshal(map[string]any{"success": true, "data": map[string]any{"provisioned": true}})
			return bodyBytes, 200, nil
		},
	}
	if err := client.pair("202"); !errors.Is(err, ErrAccount) {
		t.Fatalf("late response must be discarded after identity change, got %v", err)
	}
}

func TestRemotePeerConfirmation(t *testing.T) {
	cfg := Topology{Node: "101", Transport: "101", Peers: []Peer{{ID: 202}, {ID: 303, RemoteEnabled: true}}}
	active := []Effective{{ID: "101", Enabled: true}}
	check := func(rows []Effective, off bool, want int) {
		t.Helper()
		got := cfg.ApprovedAdditions([]uint64{202}, rows, func(id uint64) bool { return off && id == 303 })
		if len(got) != want {
			t.Fatalf("unexpected additions: %v", got)
		}
	}
	check(active, false, 1)
	check(active, true, 0)
	check(append(active, Effective{ID: "303"}), false, 0)
	cfg.Peers[1].RemoteEnabled = false
	check(active, false, 0)
}
