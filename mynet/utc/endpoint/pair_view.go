package endpoint

import (
	"os"
	"sort"

	"github.com/mynet-club/mynet_agent/mynet/utc/hub"
)

// Pair execution states exposed to the local UI. The UI must be able to say
// "你选择了走 TCP 但还没生效" (pending/degraded) and "你没选，正在走原生 UDP"
// (fallback/off) — the previous UI only showed the global switch, which made a
// peer that was never paired look identical to one that was healthy.
const (
	PairStateBridge   = "bridge"   // live TCP bridge without a GNB projection
	PairStateTCP      = "tcp"      // projection mode=2 + bridge up + lease valid
	PairStateFallback = "fallback" // effective native UDP (projection mode=0)
	PairStatePending  = "pending"  // user asked for TCP, no pair in the projection yet
	PairStateDegraded = "degraded" // pair exists but bridge/lease is not healthy
	PairStateRejected = "rejected" // cloud refused the intent (reason carries why)
	PairStateRevoking = "revoking" // user asked to disconnect, projection not refreshed yet
	PairStateOff      = "off"      // not selected, no pair
)

// PairView merges three sources for one peer: the local user intent, the gnb
// utc-v2 projection (what the cloud authorized), and the runtime lease/bridge
// (whether the TCP bridge is actually up).
type PairView struct {
	LocalID     uint64 `json:"-"`
	PeerID      uint64 `json:"peer_id"`
	PairID      uint64 `json:"pair_id,omitempty"`
	PairGen     uint64 `json:"pair_gen,omitempty"`
	Intent      string `json:"intent,omitempty"`       // on|off (empty = never selected)
	IntentState string `json:"intent_state,omitempty"` // pending|active|rejected|off
	Mode        uint8  `json:"mode"`
	BridgeUp    bool   `json:"bridge_up"`
	LeaseValid  bool   `json:"lease_valid"`
	ExpiresAt   uint64 `json:"expires_at,omitempty"`
	State       string `json:"state"` // tcp|bridge|fallback|pending|degraded|rejected|revoking|off
	Reason      string `json:"reason,omitempty"`
	UpdatedAt   uint64 `json:"updated_at,omitempty"`
}

func readProjection(path string) (hub.Projection, error) {
	var projection hub.Projection
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return projection, nil
	}
	if err != nil {
		return projection, err
	}
	return hub.Parse(raw)
}

// BuildPairViews returns one entry per peer that either has a local intent or
// appears in the current projection. Intents that never reached the projection
// stay visible as pending/rejected so the UI can explain the gap.
func BuildPairViews(stateDir, utcConfPath, myNetHome string, nowUnix uint64) ([]PairView, error) {
	intents, err := LoadPairIntents(myNetHome)
	if err != nil {
		return nil, err
	}
	projection, err := readProjection(utcConfPath)
	if err != nil {
		return nil, err
	}
	leases, _ := LoadInstalledPairLeases(stateDir)
	bridges, _ := loadBridgeStatusesWithAlive(stateDir, nil)

	byPeer := make(map[uint64]PairView, len(projection.Peers)+len(intents.List()))
	for _, peer := range projection.Peers {
		lease, hasLease := leases[peer.PairID]
		bridge, hasBridge := bridges[peer.PairID]
		// GNB's projection generation also advances on local fallback, rebind
		// and re-export. It can exceed the Core generation without a renewal.
		// Only join such a row to the exact installed lease for this peer.
		// This read-only view never changes GNB watermarks or lease material.
		samePair := (lease.SourceID == projection.LocalID && lease.PeerID == peer.PeerID) ||
			(lease.SourceID == peer.PeerID && lease.PeerID == projection.LocalID)
		rebound := peer.Mode == 2 && peer.PairGen > lease.PairGen && samePair &&
			lease.Manifest != "" && lease.Manifest == peer.Manifest && lease.ExpiresAt == peer.ExpiresAt
		bound := hasLease && (lease.PairGen == peer.PairGen || rebound)
		view := PairView{
			LocalID:    projection.LocalID,
			PeerID:     peer.PeerID,
			PairID:     peer.PairID,
			PairGen:    peer.PairGen,
			Mode:       peer.Mode,
			ExpiresAt:  peer.ExpiresAt,
			LeaseValid: bound && lease.ExpiresAt > nowUnix && (peer.ExpiresAt == 0 || peer.ExpiresAt > nowUnix),
			BridgeUp:   bound && hasBridge && bridge.PairGen == lease.PairGen && bridge.BridgeUp && bridge.Alive && bridge.ExpiresAt > nowUnix,
		}
		byPeer[peer.PeerID] = view
	}
	for _, pair := range intents.List() {
		view, ok := byPeer[pair.PeerID]
		if !ok {
			view = PairView{PeerID: pair.PeerID}
			byPeer[pair.PeerID] = view
		}
		view.Intent = pair.Intent
		if pair.RequestedAt > 0 {
			view.UpdatedAt = uint64(pair.RequestedAt)
		}
		byPeer[pair.PeerID] = view
	}

	views := make([]PairView, 0, len(byPeer))
	for peerID, view := range byPeer {
		pair, hasIntent := intents.Get(peerID)
		view = classifyPairView(view, pair, hasIntent)
		if view.State == "" {
			continue
		}
		views = append(views, view)
	}
	sort.Slice(views, func(i, j int) bool { return views[i].PeerID < views[j].PeerID })
	return views, nil
}

// classifyPairView fills IntentState/State/Reason from the merged raw fields.
func classifyPairView(view PairView, pair PairIntent, hasIntent bool) PairView {
	exported := view.Mode == hub.PeerModeAD
	switch {
	case hasIntent && pair.LastResult == PairResultRejected:
		view.IntentState = "rejected"
		view.State = PairStateRejected
		if view.Reason == "" {
			view.Reason = pair.Reason
		}
		return view
	case hasIntent && !pair.Enabled():
		if exported && view.BridgeUp && view.LeaseValid {
			// Disconnect requested but the cloud has not dropped the pair yet.
			view.IntentState = "off"
			view.State = PairStateRevoking
			view.Reason = "revoke_pending"
			return view
		}
		view.IntentState = "off"
		view.State = PairStateOff
		return view
	case hasIntent && pair.Enabled():
		view.IntentState = "pending"
		switch {
		case view.PairID == 0:
			view.State = PairStatePending
			if view.Reason == "" {
				view.Reason = pair.Reason
			}
			if view.Reason == "" {
				view.Reason = "waiting_cloud"
			}
		case exported && view.BridgeUp && view.LeaseValid:
			view.IntentState = "active"
			view.State = PairStateTCP
		case exported:
			view.State = PairStateDegraded
			switch {
			case !view.LeaseValid:
				view.Reason = "lease_expired"
			case !view.BridgeUp:
				view.Reason = "bridge_down"
			default:
				view.Reason = "not_ready"
			}
		default:
			// Projection exists (PairID != 0) but is currently DIRECT (mode=0):
			// report the actual Fail-Open blocker instead of mislabeling it as
			// "waiting_projection".
			view.State = PairStateFallback
			switch {
			case !view.LeaseValid:
				view.Reason = "lease_expired"
			case !view.BridgeUp:
				view.Reason = "bridge_down"
			default:
				view.Reason = "waiting_projection"
			}
		}
		return view
	}

	// No local intent: report what the projection currently does.
	view.IntentState = "off"
	switch {
	case view.PairID == 0:
		return PairView{}
	case exported && view.BridgeUp && view.LeaseValid:
		view.State = PairStateTCP
	case exported:
		view.State = PairStateDegraded
		switch {
		case !view.LeaseValid:
			view.Reason = "lease_expired"
		case !view.BridgeUp:
			view.Reason = "bridge_down"
		}
	default:
		view.State = PairStateFallback
	}
	return view
}

// PassiveBridges reports only configured peers missing from the projection and
// intent list. A bridge alone is not proof that GNB switched the data path.
func PassiveBridges(stateDir string, local, now uint64, pid int, missing map[uint64]uint64) []PairView {
	if local == 0 || pid <= 0 || len(missing) == 0 {
		return nil
	}
	leases, err := LoadInstalledPairLeases(stateDir)
	if err != nil {
		return nil
	}
	// Require the supervised utcd, including on Windows where the generic
	// process check only validates that the PID is positive.
	bridges, err := loadBridgeStatusesWithAlive(stateDir, func(candidate int) bool {
		return candidate == pid && isProcessAlive(candidate)
	})
	if err != nil {
		return nil
	}
	var out []PairView
	for id, lease := range leases {
		peer := lease.PeerID
		if peer == local {
			peer = lease.SourceID
		} else if lease.SourceID != local {
			continue
		}
		expected, ok := missing[peer]
		if !ok || peer == 0 || peer == local || (expected != 0 && expected != id) ||
			lease.Manifest == "" || lease.PairGen == 0 || lease.ExpiresAt <= now {
			continue
		}
		b, ok := bridges[id]
		if !ok || !b.Alive || !b.BridgeUp || b.PairGen != lease.PairGen || b.ExpiresAt <= now {
			continue
		}
		out = append(out, PairView{LocalID: local, PeerID: peer, PairID: id, PairGen: lease.PairGen,
			ExpiresAt: min(lease.ExpiresAt, b.ExpiresAt), BridgeUp: true, LeaseValid: true,
			State: PairStateBridge, Reason: "waiting_projection"})
	}
	// During renewals prefer the most recently updated live bridge per peer.
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.PeerID != b.PeerID {
			return a.PeerID < b.PeerID
		}
		if bridges[a.PairID].UpdatedAt != bridges[b.PairID].UpdatedAt {
			return bridges[a.PairID].UpdatedAt > bridges[b.PairID].UpdatedAt
		}
		return a.PairID > b.PairID
	})
	n := 0
	for _, v := range out {
		if n == 0 || out[n-1].PeerID != v.PeerID {
			out[n] = v
			n++
		}
	}
	return out[:n]
}
