package probecoord

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"slices"
	"sync"
	"time"
)

// Need was intersected with the backend's existing peer graph. Done can only
// terminate work for the reporting endpoint. No endpoint may supply an IP.
type report struct {
	NAT        string
	NATUntil   int64 `json:"nat_until"`
	Epoch      string
	Need, Done []uint64
	Ready      bool
	Pool       []uint64 // backend-projected eligible members, never client input
	last       time.Time
}
type Link struct{ A, B Key }
type Task struct {
	Link
	Ticket uint64
	Until  int64
}
type attempt struct {
	Task
	epochs   [2]string
	failures int
	retry    time.Time
}
type Scheduler struct {
	RequireNAT bool // immutable after startup
	mu         sync.Mutex
	reports    map[Key]report
	tasks      map[Link]*attempt
}

func decodeReport(raw string) (report, bool) {
	var r report
	if len(raw) > 3072 || json.Unmarshal([]byte(raw), &r) != nil || len(r.Epoch) != 16 || len(r.Need)+len(r.Done) > 32 || len(r.Pool) > 64 || (!r.Ready && len(r.Pool) > 0) {
		return report{}, false
	}
	return r, true
}

func (s *Scheduler) Report(k Key, raw string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := decodeReport(raw)
	if !ok {
		delete(s.reports, k)
		return
	}
	if s.reports == nil {
		s.reports = make(map[Key]report)
	}
	r.last = now
	s.reports[k] = r
}

// Sync updates demand only within a previously authenticated heartbeat.
// It cannot revive a retired generation, refresh NAT evidence or renew presence.
func (s *Scheduler) Sync(k Key, raw string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, ok := s.reports[k]
	if !ok || now.Sub(prev.last) >= TTL {
		return false
	}
	r, ok := decodeReport(raw)
	if !ok || r.Epoch != prev.Epoch {
		return false
	}
	r.last, r.NAT, r.NATUntil = prev.last, prev.NAT, prev.NATUntil
	s.reports[k] = r
	return true
}

func link(k Key, peer uint64) Link {
	p := k
	p.Node = peer
	if k.Node < peer {
		return Link{k, p}
	}
	return Link{p, k}
}

// Schedule coalesces both directions. A ticket is stable across refreshes,
// expires even under continuous traffic and is invalid after a network change.
func (s *Scheduler) Schedule(now time.Time, online func(Key, time.Time) bool) []Task {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tasks == nil {
		s.tasks = make(map[Link]*attempt)
	}
	demand := map[Link]bool{}
	done := map[Link]bool{}
	for k, r := range s.reports {
		if now.Sub(r.last) >= TTL || !online(k, now) {
			delete(s.reports, k)
			continue
		}
		for _, id := range r.Need {
			if id != 0 && id != k.Node {
				demand[link(k, id)] = true
			}
		}
		if r.Ready {
			for _, id := range r.Pool {
				peer := k
				peer.Node = id
				if id != 0 && id != k.Node && s.reports[peer].Ready {
					demand[link(k, id)] = true
				}
			}
		}
		for _, id := range r.Done {
			done[link(k, id)] = true
		}
	}
	for l, t := range s.tasks {
		a, b := s.reports[l.A], s.reports[l.B]
		if a.Epoch == "" || b.Epoch == "" || t.epochs != [2]string{a.Epoch, b.Epoch} || done[l] {
			delete(s.tasks, l)
			continue
		}
		if t.Ticket != 0 && (now.Unix() >= t.Until || !s.matches(a, b, t.Ticket, now)) {
			t.Ticket = 0
			t.retry = now.Add([]time.Duration{time.Hour, 4 * time.Hour, 24 * time.Hour}[min(t.failures, 2)])
			t.failures++
		}
		if !demand[l] && (t.Ticket != 0 || now.After(t.retry)) {
			delete(s.tasks, l)
		}
	}
	// Keep existing tickets stable when more peers want the same destination
	// than the endpoint's native queue can hold. Waiting pairs do not age out
	// as failed attempts before they were actually scheduled.
	var out []Task
	active := make(map[Key]int)
	for l, t := range s.tasks {
		if t.Ticket != 0 {
			out = append(out, t.Task)
			active[l.A]++
			active[l.B]++
		}
	}
	for l := range demand {
		if len(out) >= 1024 {
			break
		}
		if active[l.A] >= 32 || active[l.B] >= 32 {
			continue
		}
		a, b := s.reports[l.A], s.reports[l.B]
		mode := s.mode(a, b, now)
		if mode == relay || done[l] || a.Epoch == "" || b.Epoch == "" {
			continue
		}
		t := s.tasks[l]
		if t == nil {
			if len(s.tasks) >= 4096 {
				continue
			}
			t = &attempt{epochs: [2]string{a.Epoch, b.Epoch}}
			s.tasks[l] = t
		}
		if t.Ticket != 0 || now.Before(t.retry) {
			continue
		}
		if t.Ticket == 0 {
			var id [8]byte
			if _, err := rand.Read(id[:]); err != nil {
				continue
			}
			ticket := binary.BigEndian.Uint64(id[:])&^3 | mode
			if ticket == 0 {
				continue
			}
			t.Task = Task{Link: l, Ticket: ticket, Until: now.Unix() + 80}
		}
		out = append(out, t.Task)
		active[l.A]++
		active[l.B]++
	}
	// Limit distributed leases without shortening the attempt on every
	// refresh. A fresh observation can extend the same ticket.
	if s.RequireNAT {
		for i, t := range out {
			out[i].Until = min(t.Until, s.reports[t.A].NATUntil, s.reports[t.B].NATUntil)
		}
	}
	return out
}

// Current closes the interval between an inbound heartbeat and the next
// snapshot tick. Never reissue a ticket for a retired network generation.
func (s *Scheduler) Current(k Key, peer, ticket uint64, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := link(k, peer)
	t := s.tasks[l]
	a, b := s.reports[l.A], s.reports[l.B]
	return t != nil && s.matches(a, b, ticket, now) && t.Ticket == ticket && t.Until > now.Unix() &&
		t.epochs == [2]string{a.Epoch, b.Epoch} && now.Sub(a.last) < TTL && now.Sub(b.last) < TTL &&
		!slices.Contains(a.Done, l.B.Node) && !slices.Contains(b.Done, l.A.Node) &&
		(slices.Contains(a.Need, l.B.Node) || slices.Contains(b.Need, l.A.Node) ||
			(a.Ready && b.Ready && (slices.Contains(a.Pool, l.B.Node) || slices.Contains(b.Pool, l.A.Node))))
}

// Low two ticket bits select the initiator. W3 issued only odd tickets.
const (
	sendA        uint64 = 0
	simultaneous uint64 = 1
	sendB        uint64 = 2
	relay        uint64 = 3
)

func (s *Scheduler) mode(a, b report, now time.Time) uint64 {
	if !s.RequireNAT {
		return simultaneous
	}
	for _, r := range []report{a, b} {
		if r.NATUntil <= now.Unix() || r.NATUntil > now.Unix()+80 {
			return relay
		}
		switch r.NAT {
		case "PUBLIC", "CONE", "SYM_SEQ", "SYM_RAND":
		default:
			return relay
		}
	}
	switch {
	case a.NAT == "PUBLIC":
		return sendB
	case b.NAT == "PUBLIC":
		return sendA
	case a.NAT == "SYM_SEQ" && (b.NAT == "SYM_SEQ" || b.NAT == "CONE"), b.NAT == "SYM_SEQ" && a.NAT == "CONE":
		return simultaneous
	case a.NAT == "CONE":
		return sendB
	case b.NAT == "CONE":
		return sendA
	}
	return relay
}

func (s *Scheduler) matches(a, b report, ticket uint64, now time.Time) bool {
	// Retain failure backoff even when evidence temporarily expires.
	return ticket == 0 || s.mode(a, b, now) == ticket&3
}
