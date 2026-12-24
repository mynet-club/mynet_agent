package embedded

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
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

func (s *session) bundles() {
	var cache bundle.Cache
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

func (s *session) sync(ctx context.Context, cache *bundle.Cache, force bool) (bool, error) {
	target := bundle.Target{
		LockProjection: s.cfg.LockProjection,
		Node:           s.scope.node, Path: filepath.Join(s.scope.cache, "bundle.json"), Mode: 0600,
		Check: func() error {
			if !s.current() {
				return ErrInactive
			}
			return nil
		},
		Ready:  func() bool { _, err := os.Stat(filepath.Join(s.scope.dir, "node.conf")); return err == nil },
		Commit: func(string) error { return s.projection.Apply(ctx, s.cfg.Apply) },
	}
	updated, err := cache.Sync(ctx, target, s.projection.NeedsApply(force), func(ctx context.Context, tag string) (int, string, []byte, error) {
		var headers map[string]string
		if tag != "" {
			headers = map[string]string{"If-None-Match": tag}
		}
		code, hdr, body, e := s.client.doSigned(ctx, s.id, s.scope.gateways, http.MethodGet, bundlePath, nil, nil, headers)
		return code, hdr.Get("ETag"), body, e
	})
	if updated && err == nil {
		s.mu.Lock()
		s.state.BundleRevision++
		s.mu.Unlock()
	}
	return updated, err
}
