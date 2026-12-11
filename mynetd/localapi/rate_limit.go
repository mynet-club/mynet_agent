package localapi

import (
	"net/http"
	"strconv"
	"sync"
	"time"
)

// slidingWindowLimiter 轻量级内存滑动窗口限流器，防止本地暴力访问或 Agent 失控死循环。
type slidingWindowLimiter struct {
	mu      sync.Mutex
	buckets map[string][]time.Time
}

func newSlidingWindowLimiter() *slidingWindowLimiter {
	return &slidingWindowLimiter{
		buckets: make(map[string][]time.Time),
	}
}

// Allow 判断给定 bucket 在 window 时间窗内是否允许一次请求。
// 返回 (allowed, retryAfterSeconds)。
func (l *slidingWindowLimiter) Allow(key string, limit int, window time.Duration) (bool, int) {
	if limit <= 0 || window <= 0 {
		return true, 0
	}
	now := time.Now()
	cutoff := now.Add(-window)

	l.mu.Lock()
	defer l.mu.Unlock()

	raw := l.buckets[key]
	kept := raw[:0]
	for _, ts := range raw {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= limit {
		retrySec := int(time.Until(kept[0].Add(window)).Seconds()) + 1
		if retrySec < 1 {
			retrySec = 1
		}
		l.buckets[key] = kept
		return false, retrySec
	}
	kept = append(kept, now)
	l.buckets[key] = kept
	return true, 0
}

func (s *Server) rateLimiter() *slidingWindowLimiter {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.limiter == nil {
		s.limiter = newSlidingWindowLimiter()
	}
	return s.limiter
}

func writeRateLimited(w http.ResponseWriter, retryAfter int, msg string) {
	if retryAfter < 1 {
		retryAfter = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	writeJSON(w, http.StatusTooManyRequests, map[string]any{
		"success":     false,
		"error_code":  "RATE_LIMITED",
		"retry_after": retryAfter,
		"message":     msg,
	})
}
