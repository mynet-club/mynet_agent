package provision

import "strconv"

// ApprovedAdditions plans a background update, never a registration, removal
// or override of user intent. Existing routes stay in the caller's order.
// Cross-account peers need explicit server confirmation. An explicit denial of
// an existing peer blocks rewriting the snapshot until it is reconciled.
func (cfg Topology) ApprovedAdditions(existing []uint64, active []Effective, optedOut func(uint64) bool) []Peer {
	if !validID(cfg.Node) || cfg.Transport != cfg.Node || optedOut == nil {
		return nil
	}
	self, _ := strconv.ParseUint(cfg.Node, 10, 64)
	allowed := make(map[string]bool, len(active))
	for _, row := range active {
		if prev, seen := allowed[row.ID]; seen && prev != row.Enabled {
			return nil
		}
		allowed[row.ID] = row.Enabled
	}
	if !allowed[cfg.Node] {
		return nil
	}
	pending := make(map[uint64]bool, len(existing))
	for _, id := range existing {
		if id == 0 || id == self || pending[id] || optedOut(id) {
			return nil
		}
		if ok, listed := allowed[strconv.FormatUint(id, 10)]; listed && !ok {
			return nil
		}
		pending[id] = true
	}
	seen := make(map[uint64]bool, len(cfg.Peers))
	var added []Peer
	for _, peer := range cfg.Peers {
		if peer.ID == 0 || peer.ID == self || seen[peer.ID] {
			return nil
		}
		seen[peer.ID] = true
		if pending[peer.ID] {
			delete(pending, peer.ID)
			continue
		}
		enabled, listed := allowed[strconv.FormatUint(peer.ID, 10)]
		if (enabled || (!listed && peer.RemoteEnabled)) && !optedOut(peer.ID) {
			added = append(added, peer)
		}
	}
	if len(pending) != 0 {
		return nil
	}
	return added
}
