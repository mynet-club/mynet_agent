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
	revision int64
	updated  bool
	err      error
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
	node, dir, res, err := r.syncGeneration(ctx, gen, force)
	return node, dir, res.updated, err
}

// SyncResult returns the revision of this request, even if another request
// completes before the native caller receives its response.
func (r *Runtime) SyncResult(force bool) map[string]any {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var gen uint64
	if s := r.active.Load(); s != nil {
		gen = s.state.Generation
	}
	node, dir, res, err := r.syncGeneration(ctx, gen, force)
	if err == ErrInactive {
		return failure("尚未绑定设备或节点会话已切换")
	}
	if err != nil {
		return failure(err.Error())
	}
	return map[string]any{"ok": true, "node_id": node, "conf_dir": dir, "updated": res.updated, "bundle_revision": res.revision}
}

func (r *Runtime) syncGeneration(ctx context.Context, gen uint64, force bool) (string, string, result, error) {
	s := r.active.Load()
	if s == nil || s.state.Generation != gen || !s.current() {
		return "", "", result{}, ErrInactive
	}
	req := request{ctx, force, make(chan result, 1)}
	select {
	case <-ctx.Done():
		return "", "", result{}, ctx.Err()
	case <-s.ctx.Done():
		return "", "", result{}, ErrInactive
	case s.requests <- req:
	}
	select {
	case <-ctx.Done():
		return "", "", result{}, ctx.Err()
	case <-s.ctx.Done():
		return "", "", result{}, ErrInactive
	case res := <-req.reply:
		if !s.current() || r.active.Load() != s {
			return "", "", result{}, ErrInactive
		}
		return s.scope.node, s.scope.dir, res, res.err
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
		var stop func() bool
		if req.ctx != nil {
			if err := req.ctx.Err(); err != nil {
				cancel()
				req.reply <- result{err: err}
				continue
			}
			stop = context.AfterFunc(req.ctx, cancel)
		}
		updated, err := s.sync(ctx, &cache, req.force)
		if stop != nil {
			stop()
		}
		cancel()
		if req.reply != nil {
			req.reply <- result{updated: updated, err: err, revision: s.state.BundleRevision}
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
	s.mu.Lock()
	if err == nil {
		s.bundleError = ""
		if updated {
			s.state.BundleRevision++
		}
	} else if ctx.Err() != context.Canceled {
		s.bundleError = err.Error()
	}
	s.mu.Unlock()
	return updated, err
}
