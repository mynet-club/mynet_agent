// Package probecoord tracks backend-verified GNB heartbeats independently of WS pings.
package probecoord

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/netip"
	"sync"
	"time"
)

// Three missed 30-second lifecycle heartbeats.
const TTL = 90 * time.Second

type Key struct{ Tenant, Network, Node uint64 }
type State struct {
	Last time.Time
	Up   bool
	// May originate from a temporary socket. Only the client can correlate with signed index observations.
	Samples [2]netip.AddrPort
	Sampled time.Time
}
type row struct {
	State
	ids     [2][12]byte
	pending [2]netip.AddrPort
}
type Table struct {
	mu      sync.Mutex
	rows    map[Key]*row
	scope   map[uint64]Key
	tickets map[[12]byte]Key
	sweep   time.Time
}

func (t *Table) revoke(r *row) {
	for _, id := range r.ids {
		delete(t.tickets, id)
	}
}
func (t *Table) Beat(k Key, up, sample bool, now time.Time) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.rows == nil {
		t.rows = make(map[Key]*row)
		t.scope = make(map[uint64]Key)
		t.tickets = make(map[[12]byte]Key)
	}
	if !now.Before(t.sweep) {
		for key, r := range t.rows {
			if now.Sub(r.Last) >= TTL {
				t.revoke(r)
				delete(t.rows, key)
				delete(t.scope, key.Node)
			}
		}
		t.sweep = now.Add(time.Minute)
	}
	// Node IDs are globally unique. Reassignment invalidates the old
	// scope immediately, including unspent sampling tickets.
	if prev, ok := t.scope[k.Node]; ok && prev != k {
		t.revoke(t.rows[prev])
		delete(t.rows, prev)
	}
	t.scope[k.Node] = k
	r := t.rows[k]
	if r != nil {
		t.revoke(r)
	}
	if r == nil || !up || now.Sub(r.Last) >= TTL {
		r = &row{}
		t.rows[k] = r
	}
	r.Last, r.Up = now, up
	if !up || !sample {
		return ""
	}
	r.pending = [2]netip.AddrPort{}
	var ticket string
	for i := range r.ids {
		rand.Read(r.ids[i][:])
		t.tickets[r.ids[i]] = k
		ticket += hex.EncodeToString(r.ids[i][:])
	}
	return ticket
}
func (t *Table) Lookup(k Key, now time.Time) (State, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	r := t.rows[k]
	if r == nil || now.Sub(r.Last) >= TTL {
		return State{}, false
	}
	s := r.State
	if now.Sub(s.Sampled) >= 10*time.Minute {
		s.Samples = [2]netip.AddrPort{}
		s.Sampled = time.Time{}
	}
	return s, true
}

// Serve accepts only single-use STUN Binding Indications. No UDP replies.
func (t *Table) Serve(c *net.UDPConn, slot int) error {
	var buf [21]byte
	for {
		n, addr, err := c.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			return err
		}
		if n != 20 || string(buf[:8]) != "\x00\x11\x00\x00\x21\x12\xa4\x42" {
			continue
		}
		t.observe(slot, [12]byte(buf[8:20]), addr, time.Now())
	}
}
func (t *Table) observe(slot int, id [12]byte, addr netip.AddrPort, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	k, ok := t.tickets[id]
	if !ok {
		return
	}
	r := t.rows[k]
	if r.ids[slot] != id || now.Sub(r.Last) > 30*time.Second {
		return
	}
	delete(t.tickets, id)
	r.pending[slot] = addr
	if r.pending[0].IsValid() && r.pending[1].IsValid() {
		r.Samples = r.pending
		r.Sampled = now
	}
}

// Receipt binds a matching pair to the preceding heartbeat. Never return
// partial, old or mismatched observations, even after ticket rotation.
func (t *Table) Receipt(k Key, now time.Time) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	r := t.rows[k]
	if r == nil || !r.Up || now.Sub(r.Last) >= TTL || !r.pending[0].IsValid() || r.pending[0] != r.pending[1] {
		return ""
	}
	return hex.EncodeToString(r.ids[0][:]) + " " + r.pending[0].String()
}
