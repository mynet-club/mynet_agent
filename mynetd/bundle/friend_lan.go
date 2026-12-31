package bundle

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

// Keep only previously projected OS prefixes that belonged to a friend. This
// includes pre-upgrade bundles with no explicit friend policy. Never infer
// deletions from routes found in the operating system.
type RetiredLAN struct {
	Node     string
	Device   string
	Prefixes []string
}

// LegacyReceipt identifies the last validated pre-upgrade snapshot. Never
// copy the envelope, a route list or any credentials into the receipt.
type LegacyReceipt struct {
	Node       string
	Generation string
	Checksum   string
}

func (r LegacyReceipt) ValidFor(node string) bool {
	return node != "" && node == r.Node && len(r.Generation) > 0 && len(r.Generation) <= 64 &&
		len(r.Checksum) == 71 && strings.HasPrefix(r.Checksum, "sha256:") &&
		strings.Trim(r.Checksum[7:], "0123456789abcdef") == ""
}

// StoreEnvelope records the previous tunnel ownership before replacing the snapshot.
func StoreEnvelope(path string, body []byte, mode os.FileMode) error {
	if err := rememberRetiredLAN(path, body); err != nil {
		return err
	}
	return WriteAtomic(path, body, mode)
}

func rememberRetiredLAN(path string, body []byte) error {
	old, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	prev, err := domain.DecodeBundleEnvelope(old)
	if err != nil || prev.Gnb == nil {
		return nil
	}
	next, err := domain.DecodeBundleEnvelope(body)
	if err != nil || next.Gnb == nil || next.Node.ID != prev.Node.ID ||
		(next.Gnb.FriendLAN == nil && prev.Gnb.FriendLAN == nil) {
		return nil
	}
	before, after := domain.GenerationRevision(prev.Generation), domain.GenerationRevision(next.Generation)
	if before > 0 && after < before {
		return fmt.Errorf("refusing stale friend policy generation")
	}
	if prev.Gnb.FriendLAN == nil && next.Gnb.FriendLAN != nil && prev.Driver == "gnb" &&
		domain.VerifyBundleChecksum(old) == nil {
		receipt := LegacyReceipt{Node: prev.Node.ID, Generation: prev.Generation, Checksum: prev.Checksum}
		if receipt.ValidFor(next.Node.ID) {
			raw, _ := json.Marshal(receipt)
			// A failed proof must never prevent removing a stale route.
			_ = WriteAtomic(path+".legacy-lan", raw, 0600)
		}
	}
	if prev.Node.Interface != next.Node.Interface || prev.Node.Interface == "" {
		return nil
	}
	peers := make(map[string]bool)
	for _, policy := range []*domain.FriendLANPolicy{prev.Gnb.FriendLAN, next.Gnb.FriendLAN} {
		if policy != nil {
			for _, peer := range policy.Peers {
				peers[peer.NodeID] = true
			}
		}
	}
	candidates := make(map[string]bool)
	// Only retire explicitly received host grants, never the peer tunnel /32.
	if prev.Gnb.FriendLAN != nil {
		for _, peer := range prev.Gnb.FriendLAN.Peers {
			for _, dst := range peer.Receive {
				p, err := netip.ParsePrefix(dst)
				if err == nil && p.Bits() == 32 && p.Addr().Is4() && p.Addr().IsPrivate() && dst != peer.Host {
					candidates[dst] = true
				}
			}
		}
	}
	for _, r := range prev.Gnb.Routes {
		prefix, e := netip.ParsePrefix(r.Prefix)
		if e == nil && peers[r.NodeID] && prefix.Addr().Is4() && prefix.Masked() == prefix &&
			(prefix.Bits() == 8 || prefix.Bits() == 16 || prefix.Bits() == 24) {
			candidates[r.Prefix] = true
		}
	}
	retired := map[string]bool{}
	var pending RetiredLAN
	if raw, e := os.ReadFile(path + ".retired-lan"); e == nil && json.Unmarshal(raw, &pending) == nil &&
		pending.Node == next.Node.ID && pending.Device == next.Node.Interface {
		for _, p := range pending.Prefixes {
			retired[p] = true
		}
	}
	for _, r := range prev.Network.Routes {
		if candidates[r.Prefix] && r.Dev == prev.Node.Interface {
			retired[r.Prefix] = true
		}
	}
	for _, r := range next.Network.Routes {
		delete(retired, r.Prefix)
	}
	if len(retired) == 0 {
		return nil
	}
	out := RetiredLAN{Node: next.Node.ID, Device: next.Node.Interface}
	for dst := range retired {
		out.Prefixes = append(out.Prefixes, dst)
	}
	sort.Strings(out.Prefixes)
	raw, err := json.Marshal(out)
	if err != nil {
		return err
	}
	return WriteAtomic(path+".retired-lan", raw, 0600)
}
