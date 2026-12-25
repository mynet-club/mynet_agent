package mynet

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

type dnsFlight struct {
	done  chan struct{}
	reply []byte
}
type dnsHealth struct {
	State     string `json:"state"`
	LastError string `json:"last_error,omitempty"`
	Retry     int64  `json:"retry_unix,omitempty"`
}
type dnsPool struct {
	mu      sync.Mutex
	flights map[string]*dnsFlight
	active  [2]int
	health  map[string]dnsHealth
}

func (p *dnsPool) reset() { p.mu.Lock(); defer p.mu.Unlock(); p.health = nil }

// Called under gate.RLock. A refresh cannot publish a different policy mid-flight.
func (s *dnsHookServer) sharedAnswer(name, key string, q []byte) []byte {
	p := &s.pool
	lane := 0
	if s.rules.shouldPin(name) {
		lane = 1
	}
	p.mu.Lock()
	if f := p.flights[key]; f != nil {
		p.mu.Unlock()
		<-f.done
		out := append([]byte(nil), f.reply...)
		copy(out, q[:2])
		return out
	}
	if p.active[lane] >= 24 {
		p.mu.Unlock()
		return dnsFailure(q)
	}
	if p.flights == nil {
		p.flights = make(map[string]*dnsFlight)
	}
	f := &dnsFlight{done: make(chan struct{})}
	p.flights[key] = f
	p.active[lane]++
	p.mu.Unlock()
	f.reply = s.resolve(name, key, q)
	p.mu.Lock()
	delete(p.flights, key)
	p.active[lane]--
	close(f.done)
	p.mu.Unlock()
	return append([]byte(nil), f.reply...)
}

func (p *dnsPool) allow(up string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.health == nil {
		p.health = make(map[string]dnsHealth)
	}
	h := p.health[up]
	if h.State == "half_open" || h.Retry > time.Now().Unix() {
		return false
	}
	if h.State == "open" {
		h.State = "half_open"
		p.health[up] = h
	}
	return true
}
func (p *dnsPool) result(up string, err error) {
	p.mu.Lock()
	h := p.health[up]
	prev := h.State
	if err != nil {
		h.State = "open"
		h.LastError = err.Error()
		h.Retry = time.Now().Add(31 * time.Second).Unix()
	} else if prev != "open" {
		h.State = "healthy"
		h.Retry = 0
	}
	p.health[up] = h
	p.mu.Unlock()
	if prev != h.State {
		hookLogf("upstream=%s state=%s last_error=%s", up, h.State, h.LastError)
	}
}
func (s *dnsHookServer) lookup(name string, q []byte) []byte {
	deadline := time.Now().Add(2 * time.Second)
	for _, up := range s.rules.upstreamsFor(name) {
		budget := min(500*time.Millisecond, time.Until(deadline))
		if budget <= 0 {
			break
		}
		if !s.pool.allow(up) {
			continue
		}
		a, err := s.forward(up, q, budget)
		if err == nil {
			if len(a) < 12 || a[2]&128 == 0 || a[0] != q[0] || a[1] != q[1] {
				err = fmt.Errorf("invalid DNS reply")
			} else if code := a[3] & 15; code == 2 || code == 5 {
				err = fmt.Errorf("rcode %d", code)
			}
		}
		s.pool.result(up, err)
		if err == nil {
			return a
		}
	}
	return nil
}

type hookHealth struct {
	PID       int                  `json:"pid"`
	Tun       string               `json:"tun"`
	Updated   int64                `json:"updated_unix"`
	Upstreams map[string]dnsHealth `json:"upstreams"`
}

func (s *dnsHookServer) publishHealth() {
	s.gate.RLock()
	h := hookHealth{os.Getpid(), s.bound, time.Now().Unix(), map[string]dnsHealth{}}
	s.pool.mu.Lock()
	for _, list := range [][]string{s.rules.foreign, s.rules.domestic} {
		for _, up := range list {
			v := s.pool.health[up]
			if v.State == "" {
				v.State = "unknown"
			}
			h.Upstreams[up] = v
		}
	}
	s.pool.mu.Unlock()
	s.gate.RUnlock()
	data, _ := json.Marshal(h)
	path := dnsHookPIDFile() + ".health"
	if err := os.WriteFile(path+".tmp", data, 0600); err == nil {
		_ = os.Rename(path+".tmp", path)
	}
}
