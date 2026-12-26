package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync/atomic"
	"time"

	"github.com/mynet-club/mynet_agent/gateway/probecoord"
	"github.com/mynet-club/mynet_agent/shared/probe"
)

// Each grant is a short-lived, already authorized demand from a trusted local
// controller. Never derive grants from mere presence or NAT observations.
type Grant struct {
	ticket                uint64
	Tenant, Network, A, B uint64
	Until                 int64
}
type probeFeed struct {
	current atomic.Pointer[map[probecoord.Key]probe.Policy]
}

func readGrants(path string) ([]Grant, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 256*1024+1))
	if err != nil {
		return nil, err
	}
	var grants []Grant
	if len(data) > 256*1024 || json.Unmarshal(data, &grants) != nil || len(grants) > probe.MaxPairs {
		return nil, fmt.Errorf("invalid probe grants")
	}
	return grants, nil
}
func (s *Server) publishProbe(grants []Grant, path string, now time.Time) error {
	nodes := make(map[probecoord.Key]probe.Policy)
	index := probe.Policy{Until: now.Unix() + 5}
	if s.AutoProbe {
		for _, t := range s.scheduler.Schedule(now, s.ProbeOnline) {
			grants = append(grants, Grant{Tenant: t.A.Tenant, Network: t.A.Network, A: t.A.Node, B: t.B.Node, Until: t.Until, ticket: t.Ticket})
		}
	}
	seen := make(map[[2]uint64]bool)
	for _, g := range grants {
		if g.Tenant == 0 || g.A == 0 || g.B == 0 || g.A == g.B || g.Until <= now.Unix() || g.Until > now.Unix()+90 {
			continue
		}
		if g.A > g.B {
			g.A, g.B = g.B, g.A
		}
		a := probecoord.Key{Tenant: g.Tenant, Network: g.Network, Node: g.A}
		b := probecoord.Key{Tenant: g.Tenant, Network: g.Network, Node: g.B}
		if len(index.Pairs) >= probe.MaxPairs {
			break
		}
		x := probe.Pair{A: g.A, B: g.B, Ticket: g.ticket}
		ids := [2]uint64{g.A, g.B}
		if len(nodes[a].Pairs) >= 96 || len(nodes[b].Pairs) >= 96 || seen[ids] || !s.ProbeOnline(a, now) || !s.ProbeOnline(b, now) {
			continue
		}
		seen[ids] = true
		index.Pairs = append(index.Pairs, x)
		index.Until = min(index.Until, g.Until)
		for _, k := range []probecoord.Key{a, b} {
			p := nodes[k]
			if p.Until == 0 {
				p.Until = now.Unix() + 40
			}
			p.Until = min(p.Until, g.Until)
			p.Pairs = append(p.Pairs, x)
			nodes[k] = p
		}
	}
	if err := index.Write(path, 0, now); err != nil {
		s.feed.current.Store(nil)
		return err
	}
	s.feed.current.Store(&nodes)
	return nil
}

func (s *Server) RunProbe(ctx context.Context, input, output string) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var failed bool
	for {
		var grants []Grant
		var err error
		if input != "" {
			grants, err = readGrants(input)
		}
		if writeErr := s.publishProbe(grants, output, time.Now()); writeErr != nil {
			err = writeErr
		}
		if err != nil && !failed {
			s.logf("probe policy unavailable: %v", err)
		}
		failed = err != nil
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) nodePolicy(k probecoord.Key, now time.Time) string {
	current := s.feed.current.Load()
	if current == nil {
		return ""
	}
	p := (*current)[k]
	if p.Until <= now.Unix() || len(p.Pairs) > 96 || !s.ProbeOnline(k, now) {
		p = probe.Policy{Until: now.Unix() + 5}
	}
	filtered := make([]probe.Pair, 0, len(p.Pairs))
	for _, pair := range p.Pairs {
		peer := k
		peer.Node = pair.A
		if peer.Node == k.Node {
			peer.Node = pair.B
		}
		if !s.ProbeOnline(peer, now) {
			continue
		}
		if pair.Ticket != 0 && !s.scheduler.Current(k, peer.Node, pair.Ticket, now) {
			continue
		}
		filtered = append(filtered, pair)
	}
	p.Pairs = filtered
	data, _ := json.Marshal(p)
	return string(data)
}
