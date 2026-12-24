package embedded

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/mynetd/bundle"
)

type request struct {
	ctx   context.Context
	force bool
	reply chan result
}
type result struct {
	updated bool
	err     error
}

// Sync never redirects a queued request to a replacement session.
func (r *Runtime) Sync(ctx context.Context, force bool) (string, string, bool, error) {
	s := r.active.Load()
	if s == nil {
		return "", "", false, ErrInactive
	}
	return r.SyncGeneration(ctx, s.state.Generation, force)
}

func (r *Runtime) SyncGeneration(ctx context.Context, gen uint64, force bool) (string, string, bool, error) {
	s := r.active.Load()
	if s == nil || s.state.Generation != gen || !s.current() {
		return "", "", false, ErrInactive
	}
	req := request{ctx, force, make(chan result, 1)}
	select {
	case <-ctx.Done():
		return "", "", false, ctx.Err()
	case <-s.ctx.Done():
		return "", "", false, ErrInactive
	case s.requests <- req:
	}
	select {
	case <-ctx.Done():
		return "", "", false, ctx.Err()
	case <-s.ctx.Done():
		return "", "", false, ErrInactive
	case res := <-req.reply:
		if !s.current() || r.active.Load() != s {
			return "", "", false, ErrInactive
		}
		return s.scope.node, s.scope.dir, res.updated, res.err
	}
}

// The validator is only reusable within this generation, after a successful
// apply and while the executor's shared bundle is still the exact same file.
type validator struct {
	etag   string
	digest [32]byte
}

func (s *session) bundles() {
	var cache validator
	reported := false
	for {
		var req request
		select {
		case <-s.ctx.Done():
			return
		case <-s.report:
			if reported {
				continue
			}
			if !s.current() {
				return
			}
			ctx, cancel := context.WithTimeout(s.ctx, 15*time.Second)
			reported = s.client.reportDeviceInfo(ctx, s.id, s.scope.gateways, s.cfg.DeviceName, s.cfg.Platform) == nil
			cancel()
			continue
		case <-s.refresh:
		case req = <-s.requests:
		}
		if !s.current() {
			return
		}
		ctx, cancel := context.WithTimeout(s.ctx, 20*time.Second)
		if req.ctx != nil {
			if err := req.ctx.Err(); err != nil {
				cancel()
				req.reply <- result{err: err}
				continue
			}
			stop := context.AfterFunc(req.ctx, cancel)
			updated, err := s.sync(ctx, &cache, req.force)
			stop()
			cancel()
			req.reply <- result{updated, err}
		} else {
			_, err := s.sync(ctx, &cache, false)
			cancel()
			if err != nil && s.current() {
				s.mu.Lock()
				s.state.LastError = err.Error()
				s.mu.Unlock()
			}
		}
	}
}

func (s *session) sync(ctx context.Context, cache *validator, force bool) (bool, error) {
	path := filepath.Join(s.scope.cache, "bundle.json")
	usable := func() bool {
		if cache.etag == "" {
			return false
		}
		if _, err := os.Stat(filepath.Join(s.scope.dir, "node.conf")); err != nil {
			return false
		}
		b, e := os.ReadFile(path)
		return e == nil && sha256.Sum256(b) == cache.digest
	}
	var headers map[string]string
	if !force && usable() {
		headers = map[string]string{"If-None-Match": cache.etag}
	}
	code, hdr, body, err := s.client.doSigned(ctx, s.id, s.scope.gateways, http.MethodGet, bundlePath, nil, nil, headers)
	if err != nil {
		return false, err
	}
	if ctx.Err() != nil || !s.current() {
		return false, ErrInactive
	}
	if code == http.StatusNotModified && headers != nil && usable() {
		return false, nil
	}
	if code != http.StatusOK {
		return false, fmt.Errorf("fetch bundle HTTP %d", code)
	}
	if err = bundle.Validate(body, s.scope.node); err != nil {
		return false, err
	}
	if ctx.Err() != nil || !s.current() {
		return false, ErrInactive
	}
	*cache = validator{}
	if err = bundle.WriteAtomic(path, body, 0600); err != nil {
		return false, err
	}
	if ctx.Err() != nil || !s.current() {
		return false, ErrInactive
	}
	if err = s.cfg.Apply(); err != nil {
		return true, err
	}
	if ctx.Err() != nil || !s.current() {
		return false, ErrInactive
	}
	*cache = validator{strings.TrimSpace(hdr.Get("ETag")), sha256.Sum256(body)}
	s.mu.Lock()
	s.state.BundleRevision++
	s.mu.Unlock()
	return true, nil
}
