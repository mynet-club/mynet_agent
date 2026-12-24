package provision

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/mynet/utc/enrollment"
)

type actionHostFixture struct {
	ready        bool
	current      bool
	intents      []string
	results      []string
	applications []Topology
	disables     int
	installErr   error
	applyErr     error
}

func (h *actionHostFixture) Ready() (bool, error)                             { return h.ready, nil }
func (h *actionHostFixture) CSR() (string, error)                             { return "csr-fixture", nil }
func (h *actionHostFixture) Install(enrollment.UTCEnrollInstallRequest) error { return h.installErr }
func (h *actionHostFixture) Intent(peer uint64, on bool) error {
	h.intents = append(h.intents, fmt.Sprintf("%d:%t", peer, on))
	return nil
}
func (h *actionHostFixture) Result(peer uint64, state, reason string) error {
	h.results = append(h.results, fmt.Sprintf("%d:%s:%s", peer, state, reason))
	return nil
}
func (h *actionHostFixture) Apply(topology Topology) error {
	h.applications = append(h.applications, topology)
	return h.applyErr
}
func (h *actionHostFixture) Disable() error { h.disables++; return nil }

func actionClient(call func(string, string, any) ([]byte, int, error)) Client {
	return Client{Context: context.Background(), Node: "101", Current: func() bool { return true }, Call: call}
}

func actionReply(data any) []byte {
	raw, _ := json.Marshal(map[string]any{"success": true, "data": data})
	return raw
}

func TestExecutePairConfirmsBeforeEnablingAndApplying(t *testing.T) {
	var steps []string
	c := actionClient(func(method, path string, body any) ([]byte, int, error) {
		switch {
		case method == http.MethodPut && strings.HasSuffix(path, "/acceleration/101"):
			steps = append(steps, "enable-local")
			return actionReply(Effective{ID: "101", Enabled: true}), 200, nil
		case method == http.MethodPost && strings.HasSuffix(path, "/pair-requests"):
			steps = append(steps, "pair")
			payload, ok := body.(map[string]any)
			if !ok || payload["provision"] != true || payload["transport_id"] != "101" || payload["peer_transport_id"] != "102" {
				t.Fatalf("pair payload missing explicit provision or transport ids: %#v", body)
			}
			return actionReply(map[string]any{"provisioned": true, "pair_id": 77}), 200, nil
		case method == http.MethodGet && strings.Contains(path, "client-config"):
			steps = append(steps, "config")
			return actionReply(Topology{Transport: "101", Node: "101", Edges: []string{"edge:443"}, Peers: []Peer{{Name: "peer_102", ID: 102}}}), 200, nil
		default:
			return nil, 500, fmt.Errorf("unexpected call %s %s", method, path)
		}
	})
	h := &actionHostFixture{ready: true, current: true}
	out, err := c.Execute(Action{Operation: "pair", Node: "101", Peer: "102"}, h)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(steps, []string{"enable-local", "pair", "config"}) || out.Cloud != "paired" || !out.Applied {
		t.Fatalf("unexpected result/order: steps=%v outcome=%+v", steps, out)
	}
	if !reflect.DeepEqual(h.intents, []string{"102:true"}) {
		t.Fatalf("local intent not preserved: %v", h.intents)
	}
}

func TestExecutePairRemoteRejectKeepsIntentWithoutEnable(t *testing.T) {
	var enabledNode string
	c := actionClient(func(method, path string, body any) ([]byte, int, error) {
		if method == http.MethodPut && strings.Contains(path, "/acceleration/") {
			enabledNode = strings.TrimPrefix(path, "/api/v1/utc/acceleration/")
			return actionReply(Effective{ID: enabledNode, Enabled: true}), 200, nil
		}
		if method == http.MethodPost && strings.HasSuffix(path, "/pair-requests") {
			return actionReply(map[string]any{"provisioned": false}), 200, nil
		}
		return nil, 500, errors.New("unexpected call")
	})
	h := &actionHostFixture{ready: true}
	out, err := c.Execute(Action{Operation: "pair", Node: "101", Peer: "102"}, h)
	if err == nil || out.Cloud == "paired" || enabledNode != "101" || len(h.applications) != 0 || h.disables != 0 || !reflect.DeepEqual(h.intents, []string{"102:true"}) {
		t.Fatalf("remote rejection touched peer, applied locally, or lost intent: outcome=%+v err=%v host=%+v", out, err, h)
	}
}

func TestExecuteRevokeUsesMatchingApprovedRowAndRevision(t *testing.T) {
	var revokePath string
	var revokeBody any
	c := actionClient(func(method, path string, body any) ([]byte, int, error) {
		switch {
		case method == http.MethodGet && strings.HasPrefix(path, "/api/v1/utc/pair-requests"):
			return actionReply(map[string]any{"items": []map[string]any{
				{"id": 71, "pair_id": 88, "transport_id": "101", "state": "approved", "revision": 4},
				{"id": 92, "pair_id": 88, "transport_id": "102", "state": "approved", "revision": 4},
			}}), 200, nil
		case method == http.MethodPost && strings.Contains(path, "/pair-requests/") && strings.HasSuffix(path, "/revoke"):
			revokePath, revokeBody = path, body
			return actionReply(map[string]any{"item": map[string]any{"id": 71, "pair_id": 88, "transport_id": "101", "state": "revoked", "revision": 5}}), 200, nil
		case method == http.MethodGet && strings.Contains(path, "client-config"):
			return actionReply(Topology{Transport: "101", Node: "101", Peers: []Peer{}}), 200, nil
		default:
			return nil, 500, fmt.Errorf("unexpected call %s %s", method, path)
		}
	})
	h := &actionHostFixture{ready: true}
	out, err := c.Execute(Action{Operation: "revoke", Node: "101", Peer: "102"}, h)
	if err != nil {
		t.Fatal(err)
	}
	if revokePath != "/api/v1/utc/pair-requests/71/revoke" || !out.Applied || out.Cloud != "revoked" || h.disables != 1 {
		t.Fatalf("unexpected revoke result path=%q outcome=%+v disables=%d", revokePath, out, h.disables)
	}
	body, ok := revokeBody.(map[string]any)
	if !ok || body["expected_revision"] != uint64(4) {
		t.Fatalf("revoke must use matched row revision: %#v", revokeBody)
	}
}

func TestExecuteRevokeNotFoundDoesNotClaimRevokedOrDisable(t *testing.T) {
	c := actionClient(func(method, path string, body any) ([]byte, int, error) {
		if method == http.MethodGet && strings.HasPrefix(path, "/api/v1/utc/pair-requests") {
			return actionReply(map[string]any{"items": []any{}}), 200, nil
		}
		if method == http.MethodGet && strings.Contains(path, "client-config") {
			return actionReply(Topology{Transport: "101", Node: "101", Peers: []Peer{}}), 200, nil
		}
		return nil, 500, fmt.Errorf("unexpected call %s %s", method, path)
	})
	h := &actionHostFixture{}
	out, err := c.Execute(Action{Operation: "revoke", Node: "101", Peer: "102"}, h)
	if err != nil {
		t.Fatal(err)
	}
	if out.Cloud != "not_found" || out.Applied || h.disables != 0 {
		t.Fatalf("missing approval was falsely reported as revoked: outcome=%+v host=%+v", out, h)
	}
}

func TestExecuteSyncKeepsMultipleApprovedPeers(t *testing.T) {
	c := actionClient(func(method, path string, body any) ([]byte, int, error) {
		if method == http.MethodGet && strings.Contains(path, "client-config") {
			return actionReply(Topology{Transport: "101", Node: "101", Peers: []Peer{
				{Name: "peer_102", ID: 102}, {Name: "peer_103", ID: 103},
			}}), 200, nil
		}
		return nil, 500, fmt.Errorf("unexpected call %s %s", method, path)
	})
	h := &actionHostFixture{ready: true}
	out, err := c.Execute(Action{Operation: "sync", Node: "101"}, h)
	if err != nil {
		t.Fatal(err)
	}
	if out.Cloud != "synced" || !out.Applied || len(h.applications) != 1 || len(h.applications[0].Peers) != 2 {
		t.Fatalf("multiple approved peers were not applied: outcome=%+v apps=%+v", out, h.applications)
	}
}

func TestExecuteRejectsAddressIdentityConflictBeforeApply(t *testing.T) {
	c := actionClient(func(method, path string, body any) ([]byte, int, error) {
		if method == http.MethodGet && strings.Contains(path, "client-config") {
			return actionReply(Topology{Transport: "999", Node: "101", Peers: []Peer{{Name: "peer_102", ID: 102}}}), 200, nil
		}
		return nil, 500, fmt.Errorf("unexpected call %s %s", method, path)
	})
	h := &actionHostFixture{ready: true}
	out, err := c.Execute(Action{Operation: "sync", Node: "101"}, h)
	if err == nil || out.Applied || len(h.applications) != 0 {
		t.Fatalf("mismatched node/transport config was applied: outcome=%+v err=%v", out, err)
	}
}

func TestExecuteDiscardsLateCloudResultAfterIdentityChanges(t *testing.T) {
	current := true
	peerEnabled := false
	c := Client{Context: context.Background(), Node: "101", Current: func() bool { return current }, Call: func(method, path string, body any) ([]byte, int, error) {
		if method == http.MethodPut && strings.HasSuffix(path, "/acceleration/101") {
			peerEnabled = true
			return actionReply(Effective{ID: "101", Enabled: true}), 200, nil
		}
		if method == http.MethodPost && strings.HasSuffix(path, "/pair-requests") {
			current = false
			return actionReply(map[string]any{"provisioned": true, "pair_id": 77}), 200, nil
		}
		return nil, 500, fmt.Errorf("unexpected call %s %s", method, path)
	}}
	h := &actionHostFixture{ready: true}
	out, err := c.Execute(Action{Operation: "pair", Node: "101", Peer: "102"}, h)
	if err == nil || out.Applied || !peerEnabled || len(h.applications) != 0 || len(h.results) != 0 {
		t.Fatalf("late cloud result changed local projection: outcome=%+v err=%v host=%+v", out, err, h)
	}
}

func TestExecuteApplyFailureKeepsCloudOutcomeAndNotApplied(t *testing.T) {
	c := actionClient(func(method, path string, body any) ([]byte, int, error) {
		if method == http.MethodGet && strings.Contains(path, "client-config") {
			return actionReply(Topology{Transport: "101", Node: "101", Edges: []string{"edge:443"}, Peers: []Peer{{Name: "peer_102", ID: 102}}}), 200, nil
		}
		return nil, 500, fmt.Errorf("unexpected call %s %s", method, path)
	})
	h := &actionHostFixture{ready: true}
	h.applyErr = errors.New("apply failed")
	out, err := c.Execute(Action{Operation: "sync", Node: "101"}, h)
	if err == nil || out.Applied || out.Cloud == "" {
		t.Fatalf("apply failure must preserve cloud result and report not applied: outcome=%+v err=%v", out, err)
	}
}

func TestExecuteRejectsInvalidOrStaleIdentityBeforeCloudWrites(t *testing.T) {
	var calls int
	c := Client{Node: "101", Current: func() bool { return false }, Call: func(string, string, any) ([]byte, int, error) {
		calls++
		return nil, 0, errors.New("unexpected cloud call")
	}}
	h := &actionHostFixture{}
	if _, err := c.Execute(Action{Operation: "pair", Node: "101", Peer: "101"}, h); err == nil {
		t.Fatal("self-pair was accepted")
	}
	if _, err := c.Execute(Action{Operation: "pair", Node: "101", Peer: "102"}, h); err == nil {
		t.Fatal("stale identity was accepted")
	}
	if calls != 0 || len(h.intents) != 0 {
		t.Fatalf("invalid/stale action performed work: calls=%d intents=%v", calls, h.intents)
	}
}
