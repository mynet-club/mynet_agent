package bundle

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"os"
	"strings"
)

// Fetch signs with the host's node transport. A blank validator means unconditional.
type Fetch func(context.Context, string) (int, string, []byte, error)

// Cache belongs to one serialized downloader. An ETag on disk alone cannot
// establish which identity fetched the file or whether projection succeeded.
type Cache struct {
	node, path, tag string
	digest          [32]byte
}

// Target describes one node's projection owned by the calling session.
type Target struct {
	LockProjection func(context.Context) (func(), error) // optional shared-container lock
	Node, Path     string
	Mode           os.FileMode
	Check          func() error            // verify that the initiating session still owns this operation
	Ready          func() bool             // optional additional condition for reusing a projection
	Commit         func(etag string) error // synchronous, after atomic replacement
}

func (c *Cache) usable(t Target) bool {
	if c.tag == "" || c.node != t.Node || c.path != t.Path || (t.Ready != nil && !t.Ready()) {
		return false
	}
	b, e := os.ReadFile(t.Path)
	return e == nil && sha256.Sum256(b) == c.digest
}

// Sync returns true once the input file has been replaced, even if Commit
// fails. A failed commit must be retried with an unconditional request.
func (c *Cache) Sync(ctx context.Context, t Target, force bool, fetch Fetch) (bool, error) {
	if t.Node == "" || t.Path == "" || t.Check == nil || t.Commit == nil || fetch == nil {
		return false, fmt.Errorf("incomplete bundle target")
	}
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return t.Check()
	}
	if err := check(); err != nil {
		return false, err
	}
	// Another process can finish a newer projection while we download.
	// Atomic replacement changes file identity even for identical contents.
	var before os.FileInfo
	if t.LockProjection != nil {
		info, e := os.Stat(t.Path)
		if e != nil && !os.IsNotExist(e) {
			return false, e
		}
		before = info
	}
	tag := ""
	if !force && c.usable(t) {
		tag = c.tag
	}
	code, etag, body, err := fetch(ctx, tag)
	if err != nil {
		return false, err
	}
	if t.LockProjection != nil {
		unlock, e := t.LockProjection(ctx)
		if e != nil {
			return false, e
		}
		defer unlock()
		after, e := os.Stat(t.Path)
		if e != nil && !os.IsNotExist(e) {
			return false, e
		}
		if (before == nil) != (after == nil) || (before != nil && !os.SameFile(before, after)) {
			return false, fmt.Errorf("bundle replaced during download")
		}

	}
	if err = check(); err != nil {
		return false, err
	}
	if code == http.StatusNotModified && tag != "" && c.usable(t) {
		return false, nil
	}
	if code != http.StatusOK {
		return false, fmt.Errorf("fetch bundle HTTP %d", code)
	}
	if err = Validate(body, t.Node); err != nil {
		return false, err
	}
	if err = check(); err != nil {
		return false, err
	}
	*c = Cache{}
	if err = StoreEnvelope(t.Path, body, t.Mode); err != nil {
		return false, err
	}
	if err = check(); err != nil {
		return true, err
	}
	etag = strings.TrimSpace(etag)
	if err = t.Commit(etag); err != nil {
		return true, err
	}
	if err = check(); err != nil {
		return true, err
	}
	*c = Cache{node: t.Node, path: t.Path, tag: etag, digest: sha256.Sum256(body)}
	return true, nil
}
