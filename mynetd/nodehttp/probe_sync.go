package nodehttp

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mynet-club/mynet_agent/shared/probe"
)

var errUnavailable = errors.New("probe sync unavailable")

type probeSync struct {
	sent    atomic.Uint64
	hint    atomic.Bool
	rebound atomic.Bool
	mu      sync.Mutex
	applied uint64
	base    string
	until   time.Time
}

func (p *probeSync) allowed(base string, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return now.Before(p.until) && strings.HasPrefix(p.base, "https://") && (base == "" || base == p.base)
}

// Keep delayed responses from replacing a newer grant or revocation.
func (c *Client) acceptPolicy(ctx context.Context, r Request, seq uint64, base string, heartbeat bool, h http.Header) error {
	p := &c.fast
	p.mu.Lock()
	defer p.mu.Unlock()
	if seq <= p.applied || ctx.Err() != nil || !r.Current() {
		return context.Canceled
	}
	if heartbeat {
		p.base = ""
		if h.Get(probe.SyncHeader) == "1" && c.ProbeDir != "" {
			p.base = base
			p.until = time.Now().Add(90 * time.Second)
		}
	} else if base != p.base || !time.Now().Before(p.until) {
		return errUnavailable
	}
	p.applied = seq
	return installProbe(c.ProbeDir, r.Node, h.Get(probe.Header), r.Current)
}

// The socket supplies no policy, endpoint or identity. A hint only wakes a
// bounded, independently signed request to the last negotiated TLS origin.
func (c *Client) ProbeEvent(name string) bool {
	if name != probe.Changed {
		return false
	}
	c.fast.hint.Store(true)
	return true
}

// NetworkRebound invalidates the backoff of outstanding local demand. It
// does not create demand, renew a grant, or change the negotiated origin.
func (c *Client) NetworkRebound() {
	c.fast.rebound.Store(true)
}

type syncPlan struct {
	key         string
	next, limit time.Time
	attempt     int
	pending     bool
	window      time.Time
	requests    int
}

// Retain both the minimum spacing and rolling request budget across a handoff.
func (p *syncPlan) rebound() {
	p.key, p.attempt, p.next = "", 0, time.Time{}
}

func (p *syncPlan) due(now time.Time, need []string, hint bool) bool {
	sort.Strings(need)
	key := strings.Join(need, ",")
	if key != p.key {
		p.key, p.attempt, p.next = key, 0, time.Time{}
	}
	p.pending = p.pending || hint
	if !now.Before(p.window) {
		p.window = now.Add(30 * time.Second)
		p.requests = 0
	}
	if p.requests >= 6 || now.Before(p.limit) || (!p.pending && (key == "" || p.attempt >= 4 || now.Before(p.next))) {
		return false
	}
	p.requests++
	p.pending = false
	p.limit = now.Add(3 * time.Second)
	if key != "" && p.attempt < 4 {
		p.next = now.Add([...]time.Duration{3, 6, 12, 30}[p.attempt] * time.Second)
		p.attempt++
	}
	return true
}

func (c *Client) RunProbeSync(ctx context.Context, current func() bool, send func(context.Context, string, []byte) error) {
	if c.ProbeDir == "" {
		return
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var plan syncPlan
	var retry time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		now := time.Now()
		if !c.fast.allowed("", now) {
			continue
		}
		if !current() {
			return
		}
		need, _, _, ok := readDemand(c.ProbeDir, now)
		if !ok {
			continue
		}
		if c.fast.rebound.Swap(false) {
			plan.rebound()
		}
		hint := c.fast.hint.Swap(false)
		if !retry.IsZero() && !now.Before(retry) {
			hint = true
		}
		if !plan.due(now, need, hint) {
			continue
		}
		body, _ := c.probe.probeDemand(c.ProbeDir, []byte("{}"), []byte("{}"), now)
		if len(body) <= 2 {
			continue
		}
		req, cancel := context.WithTimeout(ctx, 6*time.Second)
		err := send(req, probe.SyncPath, body)
		cancel()
		// A listener with no local traffic gets one retry for a lost wake-up pull.
		if err != nil && len(need) == 0 && retry.IsZero() {
			retry = time.Now().Add(3 * time.Second)
		} else {
			retry = time.Time{}
		}
	}
}
