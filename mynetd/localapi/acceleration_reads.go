package localapi

import (
	"context"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Protect older clients that read the directory on every runtime event.
// Only the presentation endpoint uses these snapshots. Authorization for a
// write always goes through fetchAuthoritativeAcceleration without caching.
type accelerationDeviceReads struct {
	mu        sync.Mutex
	session   string
	snapshots map[string]*deviceSnapshot
	limited   *deviceSnapshot
}
type deviceSnapshot struct {
	done    chan struct{}
	raw     []byte
	code    int
	err     error
	until   time.Time
	backoff time.Duration
}

func (s *Server) readAccelerationDevices(ctx context.Context, cred *mcpCredential, path string, header http.Header) ([]byte, int, error) {
	c := &s.deviceReads
	session := accelerationSession(cred)
	c.mu.Lock()
	if c.session != session {
		c.session, c.snapshots, c.limited = session, make(map[string]*deviceSnapshot), nil
	}
	now := time.Now()
	prev := c.snapshots[path]
	if c.limited != nil && now.Before(c.limited.until) {
		prev = c.limited
	}
	if prev != nil && (prev.until.IsZero() || now.Before(prev.until)) {
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		case <-prev.done:
			return prev.result(header)
		}
	}
	next := &deviceSnapshot{done: make(chan struct{})}
	if prev != nil {
		next.backoff = prev.backoff
	}
	if len(c.snapshots) >= 4 && prev == nil {
		for key := range c.snapshots {
			delete(c.snapshots, key)
			break
		}
	}
	c.snapshots[path] = next
	c.mu.Unlock()

	h := make(http.Header)
	raw, code, err := s.mcpCloudCallWithHeaders(ctx, cred, http.MethodGet, path, nil, h)
	c.mu.Lock()
	defer c.mu.Unlock()
	next.raw, next.code, next.err = raw, code, err
	ttl := 30 * time.Second
	switch {
	case ctx.Err() != nil && err != nil:
		ttl = 0
	case code == http.StatusTooManyRequests:
		seconds, e := strconv.ParseUint(h.Get("Retry-After"), 10, 32)
		if e != nil {
			seconds = 60
		}
		ttl = time.Duration(max(5, seconds)) * time.Second
		if session == c.session {
			c.limited = next
		}
	case code == http.StatusUnauthorized:
		ttl = time.Minute
	case err != nil || code != http.StatusOK:
		next.backoff = min(5*time.Minute, max(5*time.Second, next.backoff*2))
		ttl = next.backoff
	default:
		next.backoff = 0
	}
	next.until = time.Now().Add(ttl)
	close(next.done)
	return next.result(header)
}

func (d *deviceSnapshot) result(header http.Header) ([]byte, int, error) {
	if d.code == http.StatusTooManyRequests {
		header.Set("Retry-After", strconv.FormatInt(int64(max(0, time.Until(d.until)+time.Second-1)/time.Second), 10))
	}
	return d.raw, d.code, d.err
}
