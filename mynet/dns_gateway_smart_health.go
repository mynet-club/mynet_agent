package mynet

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"sort"
	"sync"
	"time"
)

var (
	errSmartAnswer   = errors.New("invalid or unsafe DNS answer")
	errSmartPositive = errors.New("probe missing address")
	errSmartNegative = errors.New("probe negative mismatch")
)

type SmartDNSHealth struct {
	Reason      string `json:"reason,omitempty"`
	ProbeReason string `json:"probe_reason,omitempty"`

	Pool      string `json:"pool"`
	Endpoint  string `json:"endpoint"`
	Bind      string `json:"bind,omitempty"`
	State     string `json:"state"`
	Samples   uint64 `json:"samples"`
	Successes uint64 `json:"successes"`
	LatencyMS int64  `json:"latency_ms"`
	LastCheck int64  `json:"last_check"`
	Failures  int    `json:"consecutive_failures"`
	Probe     bool   `json:"probe"`
	Selected  bool   `json:"selected"`
}

type smartEndpoint struct {
	sync.Mutex
	SmartDNSHealth
	addr          string
	cooldown      time.Time
	recovery      int
	checking      bool
	cleanProbes   int
	probeCooldown time.Time
}

func (e *smartEndpoint) snapshot() SmartDNSHealth {
	e.Lock()
	defer e.Unlock()
	return e.SmartDNSHealth
}
func (e *smartEndpoint) observe(now time.Time, elapsed time.Duration, err error, probe bool) {
	e.Lock()
	defer e.Unlock()
	e.LastCheck = now.Unix()
	e.Probe = probe
	e.Samples++
	// A wildcard, filtered control name or domain-specific SERVFAIL is
	// evidence about that answer, not a transport outage for every client.
	if errors.Is(err, errSmartAnswer) || errors.Is(err, errSmartPositive) || errors.Is(err, errSmartNegative) {
		reason := "INVALID_ANSWER"
		if errors.Is(err, errSmartPositive) {
			reason = "POSITIVE_MISMATCH"
		}
		if errors.Is(err, errSmartNegative) {
			reason = "NEGATIVE_MISMATCH"
		}
		if probe {
			e.ProbeReason = reason
			e.cleanProbes = 0
			e.probeCooldown = now.Add(30 * time.Second)
		}
		e.recovery = 0
		if e.State != "unavailable" {
			e.State = "degraded"
			e.Reason = reason
			e.Failures = 0
		}
		return
	}
	if probe && e.ProbeReason != "" {
		if err != nil {
			e.cleanProbes = 0
		} else {
			e.cleanProbes++
			if e.cleanProbes >= 2 && !now.Before(e.probeCooldown) {
				e.ProbeReason = ""
			}
		}
	}
	if err != nil {
		e.Failures++
		e.recovery = 0
		var cert *tls.CertificateVerificationError
		e.Reason = "EXCHANGE_FAILED"
		var ne net.Error
		if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout() {
			e.Reason = "TIMEOUT"
		}
		if errors.As(err, &cert) {
			e.Reason = "CERTIFICATE_MISMATCH"
		}
		if e.Failures >= 3 || cert != nil {
			e.State = "unavailable"
			e.cooldown = now.Add(30 * time.Second)
		} else if e.State != "unavailable" {
			e.State = "degraded"
		}
		return
	}
	e.Successes++
	e.Failures = 0
	latency := max(int64(1), elapsed.Milliseconds())
	if e.LatencyMS == 0 {
		e.LatencyMS = latency
	} else {
		e.LatencyMS = (3*e.LatencyMS + latency) / 4
	}
	if e.State == "unavailable" {
		e.recovery++
		if e.recovery < 2 || now.Before(e.cooldown) {
			return
		}
	}
	e.State = "healthy"
	e.Reason = e.ProbeReason
	if e.Reason != "" {
		e.State = "degraded"
	}
}

// Private resolvers cannot be probed with external control names. Allow
// one real request after cooldown, without duplicating the query.
func (e *smartEndpoint) acquire(now time.Time) (allowed, checking bool) {
	e.Lock()
	defer e.Unlock()
	if e.State != "unavailable" {
		return true, false
	}
	if e.checking || now.Before(e.cooldown) {
		return false, false
	}
	e.checking = true
	return true, true
}

func (s *smartDNSRuntime) candidates(bind, pool string) []*smartEndpoint {
	var all []*smartEndpoint
	costs := map[*smartEndpoint]int64{}
	for _, ep := range s.pools[pool] {
		item := s.endpoints[smartBindKey(bind, pool, ep)]
		if item == nil {
			continue
		}
		item.Lock()
		health := item.SmartDNSHealth
		cooling := item.checking || time.Now().Before(item.cooldown)
		item.Unlock()
		if health.State == "unavailable" && cooling {
			continue
		}
		all = append(all, item)
		costs[item] = int64(health.Failures)*5000 + health.LatencyMS
		if health.State == "unavailable" {
			costs[item] += 60000
		} else if health.State == "degraded" {
			costs[item] += 5000
		}
		if health.Samples == 0 {
			costs[item] = 3000
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return costs[all[i]] < costs[all[j]] })
	return all
}

func (s *smartDNSRuntime) queryPool(ctx context.Context, bind, pool string, query []byte) []byte {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	for _, up := range s.candidates(bind, pool) {
		if ctx.Err() != nil {
			break
		}
		allowed, checking := up.acquire(time.Now())
		if !allowed {
			continue
		}
		step, stop := context.WithTimeout(ctx, 1800*time.Millisecond)
		start := time.Now()
		answer, e := s.exchange(step, up.addr, bind, query, pool == "private")
		stop()
		if ctx.Err() == nil {
			up.observe(time.Now(), time.Since(start), e, false)
		}
		if checking {
			up.Lock()
			up.checking = false
			up.Unlock()
		}
		if ctx.Err() != nil {
			break
		}

		if e == nil {
			return answer
		}
	}
	return nil
}

func smartPositiveControl(a []byte) bool {
	return len(a) >= 12 && a[3]&15 == 0 && len(extractDNSAnswerAIDs(a)) > 0 && !smartFilterAddress(a)
}
func smartNegativeControl(a []byte) bool {
	return len(a) >= 12 && a[3]&15 == 3 && binary.BigEndian.Uint16(a[6:]) == 0
}

// Passive observations do not include cache hits. Probe only controlled
// material. The private pool never receives an external name from this loop.
func (s *smartDNSRuntime) monitor(ctx context.Context) {
	if smartMatches("example.com", s.plan.PrivateDomains) || smartMatches("mynet-health.invalid", s.plan.PrivateDomains) {
		return
	}
	var items []*smartEndpoint
	for _, v := range s.endpoints {
		if v.Pool != "private" {
			items = append(items, v)
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Bind != items[j].Bind {
			return items[i].Bind < items[j].Bind
		}
		if items[i].Pool != items[j].Pool {
			return items[i].Pool < items[j].Pool
		}
		return items[i].addr < items[j].addr
	})
	if len(items) == 0 {
		return
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	next := 0
	for {
		var wg sync.WaitGroup
		selected := map[string]bool{}
		for n := 0; n < len(items) && len(selected) < 2; n++ {
			item := items[next]
			next = (next + 1) % len(items)
			h := item.snapshot()
			group := h.Pool
			if selected[group] || time.Now().Unix()-h.LastCheck < 60 {
				continue
			}
			selected[group] = true
			wg.Add(1)
			go func() {
				defer wg.Done()
				step, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
				defer cancel()
				start := time.Now()
				pos, e := s.exchange(step, item.addr, item.Bind, buildDNSQueryMsg("example.com"), false)
				if e == nil && !smartPositiveControl(pos) {
					e = errSmartPositive
				}
				if e == nil {
					neg, err := s.exchange(step, item.addr, item.Bind, buildDNSQueryMsg("mynet-health.invalid"), false)
					if err != nil {
						e = err
					} else if !smartNegativeControl(neg) {
						e = errSmartNegative
					}
				}
				if ctx.Err() == nil {
					item.observe(time.Now(), time.Since(start), e, true)
				}
			}()
		}
		wg.Wait()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (s *smartDNSRuntime) status() SmartDNSStatus {
	st := SmartDNSStatus{Generation: s.plan.Generation, Ready: true, UpdatedAt: time.Now().Unix(), CacheHits: s.cache.hits.Load(), CacheMisses: s.cache.misses.Load()}
	for _, v := range s.endpoints {
		h := v.snapshot()
		items := s.candidates(h.Bind, h.Pool)
		h.Selected = len(items) > 0 && items[0] == v
		st.Health = append(st.Health, h)
	}
	sort.SliceStable(st.Health, func(i, j int) bool {
		a, b := st.Health[i], st.Health[j]
		return smartBindKey(a.Bind, a.Pool, a.Endpoint) < smartBindKey(b.Bind, b.Pool, b.Endpoint)
	})
	return st
}
