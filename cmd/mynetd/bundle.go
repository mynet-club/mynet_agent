package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/mynet-club/mynet_agent/mynetd/bundle"
	"github.com/mynet-club/mynet_agent/shared"
)

// bundleStore 把后端下发的 BundleEnvelope 落到 $MYNET_HOME/var/bundle.json。
//
// The daemon owns execution and refresh ordering. The shared downloader
// owns envelope identity, conditional requests and the atomic input file.
type bundleStore struct {
	mu             sync.Mutex
	path, etagPath string
	cache          bundle.Cache
	client         *backClient
	owner          *nodeIdentity
}

type bundleSignerKey struct{}

func newBundleStore(client *backClient) *bundleStore {
	dir := shared.VarDir()
	return &bundleStore{client: client, path: filepath.Join(dir, "bundle.json"), etagPath: filepath.Join(dir, "bundle.etag")}
}

func (s *bundleStore) Sync(ctx context.Context, fetch bundle.Fetch) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.client.currentIdentity()
	if id == nil {
		return "", fmt.Errorf("missing bundle identity")
	}
	if id != s.owner {
		s.cache = bundle.Cache{}
		s.owner = id
	}
	// Pin the request across failover and authentication retries. Reacquire
	// the read lock only for committing, never while waiting on the network.
	ctx = context.WithValue(ctx, bundleSignerKey{}, id)
	locked := false
	target := bundle.Target{Node: id.nodeID, Path: s.path, Mode: 0600,
		LockProjection: func(context.Context) (func(), error) {
			s.client.idMu.RLock()
			if !s.client.inScope() || s.client.id != id {
				s.client.idMu.RUnlock()
				return nil, fmt.Errorf("bundle identity changed")
			}
			locked = true
			return s.client.idMu.RUnlock, nil
		},
		Check: func() error {
			if !s.client.inScope() || !locked && s.client.currentIdentity() != id {
				return fmt.Errorf("bundle identity changed")
			}
			return nil
		},
		Commit: func(tag string) error {
			// Keep the legacy file for tooling, but never infer ownership from it.
			if tag == "" {
				if err := os.Remove(s.etagPath); err != nil && !os.IsNotExist(err) {
					return err
				}
				return nil
			}
			return bundle.WriteAtomic(s.etagPath, []byte(tag+"\n"), 0600)
		},
	}
	updated, err := s.cache.Sync(ctx, target, false, fetch)
	if err != nil {
		return "", err
	}
	if updated {
		return "updated", nil
	}
	return "unchanged", nil
}
