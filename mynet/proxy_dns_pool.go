package mynet

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// dnsDefaultHedgeDelay 主上游在该时间内无应答则并行竞速次上游（不打扰快主路径）。
	dnsDefaultHedgeDelay = 120 * time.Millisecond
	// dnsCircuitBaseBackoff 熔断起始退避（按连续失败倍增，封顶 31s）。
	dnsCircuitBaseBackoff = 10 * time.Second
	dnsCircuitMaxBackoff  = 31 * time.Second
)

type dnsFlight struct {
	done  chan struct{}
	reply []byte
}

type dnsHealth struct {
	State            string  `json:"state"`
	LastError        string  `json:"last_error,omitempty"`
	Retry            int64   `json:"retry_unix,omitempty"`
	RTTMs            float64 `json:"rtt_ms,omitempty"`
	ConsecutiveFails int     `json:"consecutive_fails,omitempty"`
}

type dnsPool struct {
	mu         sync.Mutex
	flights    map[string]*dnsFlight
	active     [2]int
	health     map[string]dnsHealth
	hedgedWins atomic.Uint64
}

func (p *dnsPool) reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.health = nil
}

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
		if len(out) >= 2 && len(q) >= 2 {
			copy(out, q[:2])
		}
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
	p.resultWithRTT(up, err, 0)
}

func (p *dnsPool) resultWithRTT(up string, err error, rtt time.Duration) {
	p.mu.Lock()
	if p.health == nil {
		p.health = make(map[string]dnsHealth)
	}
	h := p.health[up]
	prev := h.State
	if err != nil {
		h.ConsecutiveFails++
		h.State = "open"
		h.LastError = err.Error()
		backoff := dnsCircuitBaseBackoff
		for i := 1; i < h.ConsecutiveFails && backoff < dnsCircuitMaxBackoff; i++ {
			backoff *= 2
		}
		if backoff > dnsCircuitMaxBackoff {
			backoff = dnsCircuitMaxBackoff
		}
		h.Retry = time.Now().Add(backoff).Unix()
	} else {
		h.ConsecutiveFails = 0
		h.State = "healthy"
		h.LastError = ""
		h.Retry = 0
		if rtt > 0 {
			ms := float64(rtt.Microseconds()) / 1000.0
			if h.RTTMs <= 0 {
				h.RTTMs = ms
			} else {
				h.RTTMs = 0.7*h.RTTMs + 0.3*ms
			}
		}
	}
	p.health[up] = h
	p.mu.Unlock()
	if prev != h.State {
		hookLogf("upstream=%s state=%s last_error=%s", up, h.State, h.LastError)
	}
}

func validateDNSReply(q, a []byte) error {
	if len(a) < 12 || a[2]&128 == 0 || a[0] != q[0] || a[1] != q[1] {
		return fmt.Errorf("invalid DNS reply")
	}
	if code := a[3] & 15; code == 2 || code == 5 {
		return fmt.Errorf("rcode %d", code)
	}
	return nil
}

func (s *dnsHookServer) queryOneUpstream(up string, q []byte, budget time.Duration) ([]byte, error) {
	start := time.Now()
	a, err := s.forward(up, q, budget)
	if err == nil {
		err = validateDNSReply(q, a)
	}
	s.pool.resultWithRTT(up, err, time.Since(start))
	if err != nil {
		return nil, err
	}
	return a, nil
}

func (s *dnsHookServer) effectiveHedgeDelay() time.Duration {
	if s.hedgeDelay > 0 {
		return s.hedgeDelay
	}
	return dnsDefaultHedgeDelay
}

func (s *dnsHookServer) lookup(name string, q []byte) []byte {
	upstreams := s.rules.upstreamsFor(name)
	if len(upstreams) == 0 {
		return nil
	}
	deadline := time.Now().Add(2 * time.Second)

	// 收集本轮可尝试的上游；若全部处于熔断（如休眠唤醒/Wi-Fi 刚切回），
	// 则触发 fail-open 探测，避免 DNS 被锁死 31s。
	candidates := make([]string, 0, len(upstreams))
	for _, up := range upstreams {
		if s.pool.allow(up) {
			candidates = append(candidates, up)
		}
	}
	if len(candidates) == 0 {
		candidates = append(candidates, upstreams...)
	}

	// 多路阶梯竞速（Hedged Request）：
	// 优先打第 1 个上游；若其在 hedgeDelay 内返回成功，则完全不打第 2 个上游；
	// 若超时未回或快速失败，立刻并行拉起第 2 个上游竞速，取先到的有效应答。
	if len(candidates) >= 2 {
		type raceRes struct {
			idx int
			ans []byte
			err error
		}
		resCh := make(chan raceRes, 2)
		var abandoned atomic.Bool
		startIdx := func(idx int) {
			budget := min(500*time.Millisecond, time.Until(deadline))
			if budget <= 0 {
				resCh <- raceRes{idx: idx, err: fmt.Errorf("deadline exceeded")}
				return
			}
			start := time.Now()
			ans, err := s.forward(candidates[idx], q, budget)
			if err == nil {
				err = validateDNSReply(q, ans)
			}
			// 若竞速已结束返回，禁止迟到的落败协程再污染 pool.health（防竞态与误熔断已恢复节点）。
			if !abandoned.Load() {
				s.pool.resultWithRTT(candidates[idx], err, time.Since(start))
			}
			resCh <- raceRes{idx: idx, ans: ans, err: err}
		}
		go startIdx(0)
		hedge := time.NewTimer(s.effectiveHedgeDelay())
		launchedSecond := false
		pending := 1
		for pending > 0 {
			select {
			case r := <-resCh:
				pending--
				if r.err == nil && r.ans != nil {
					abandoned.Store(true)
					hedge.Stop()
					if r.idx == 1 {
						s.pool.hedgedWins.Add(1)
						// 若次上游在主上游仍在挂起时胜出，立即将挂起的主上游置入冷却，
						// 避免后续查询继续撞向黑洞主上游。
						if pending > 0 {
							s.pool.resultWithRTT(candidates[0], fmt.Errorf("primary stalled behind hedged secondary"), 0)
						}
					}
					return r.ans
				}
				if !launchedSecond && time.Until(deadline) > 0 {
					hedge.Stop()
					launchedSecond = true
					pending++
					go startIdx(1)
				}
			case <-hedge.C:
				if !launchedSecond && time.Until(deadline) > 0 {
					launchedSecond = true
					pending++
					go startIdx(1)
				}
			}
		}
		abandoned.Store(true)
		hedge.Stop()
		candidates = candidates[2:]
	}

	// 剩余候补上游顺序兜底
	for _, up := range candidates {
		budget := min(500*time.Millisecond, time.Until(deadline))
		if budget <= 0 {
			break
		}
		if ans, err := s.queryOneUpstream(up, q, budget); err == nil {
			return ans
		}
	}
	return nil
}

type dnsCacheStats struct {
	Entries    int    `json:"entries"`
	Hits       uint64 `json:"hits"`
	Misses     uint64 `json:"misses"`
	StaleHits  uint64 `json:"stale_hits"`
	Prefetches uint64 `json:"prefetches"`
}

type hookHealth struct {
	PID        int                  `json:"pid"`
	Tun        string               `json:"tun"`
	Updated    int64                `json:"updated_unix"`
	Upstreams  map[string]dnsHealth `json:"upstreams"`
	Cache      dnsCacheStats        `json:"cache"`
	HedgedWins uint64               `json:"hedged_wins,omitempty"`
}

func (s *dnsHookServer) publishHealth() {
	s.gate.RLock()
	h := hookHealth{
		PID:        os.Getpid(),
		Tun:        s.bound,
		Updated:    time.Now().Unix(),
		Upstreams:  map[string]dnsHealth{},
		HedgedWins: s.pool.hedgedWins.Load(),
	}
	if s.cache != nil {
		h.Cache = s.cache.stats()
	}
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
