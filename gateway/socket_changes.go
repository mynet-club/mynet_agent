package gateway

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// One loop per active gateway. Laravel authorizes the initial connection.
// A change only invalidates a lease, never grants one.
type socketLease struct {
	scope, policy string
	revision      int64
	expires       time.Time
}

type socketGroupKey struct{ scope, policy string }
type socketMember struct {
	conn       *Conn
	authorized int64
}
type socketGroup struct {
	revision int64
	nodes    map[string]socketMember
}
type socketWatcher struct {
	sync.Mutex
	groups  map[socketGroupKey]*socketGroup
	running bool
}

type nodeChange struct {
	ID       string `json:"id"`
	Revision int64  `json:"revision"`
}

type socketDelta struct {
	Head     *int64
	Nodes    []nodeChange
	Policies map[string]string
}

const socketPath = "/_internal/gateway/entry-verify"

func (s *Server) checkSocket(ctx context.Context, node string) (socketLease, bool) {
	var l socketLease
	u, err := s.resolveUpstream(socketPath)
	if err != nil {
		return l, false
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return l, false
	}
	req.Header.Set(NodeIDHeader, node)
	s.forwardEntry(req)
	resp, err := nodeUpstreamClient.Do(req)
	if err != nil {
		return l, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return l, false
	}
	l.scope = resp.Header.Get("X-MyNet-Socket-Scope")
	l.policy = resp.Header.Get("X-MyNet-Socket-Policy")
	l.revision, err = strconv.ParseInt(resp.Header.Get("X-MyNet-Socket-Revision"), 10, 64)
	if err != nil || l.revision < 0 || l.scope == "" || len(l.policy) != 64 {
		return l, false
	}
	if e, ok := ctx.Value(entryKey{}).(entry); ok && e.cert != "" {
		raw, err := url.PathUnescape(e.cert)
		if err != nil {
			return l, false
		}
		block, _ := pem.Decode([]byte(raw))
		if block == nil {
			return l, false
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !time.Now().Before(cert.NotAfter) {
			return l, false
		}
		l.expires = cert.NotAfter
	}
	return l, true
}

func (s *Server) trackSocket(c *Conn, l socketLease) func() {
	w := &s.socketChanges
	w.Lock()
	if w.groups == nil {
		w.groups = make(map[socketGroupKey]*socketGroup)
	}
	key := socketGroupKey{l.scope, l.policy}
	g := w.groups[key]
	if g == nil {
		g = &socketGroup{revision: l.revision, nodes: make(map[string]socketMember)}
		w.groups[key] = g
	}
	// A handshake can complete out of order. Replay from its older watermark.
	if l.revision < g.revision {
		g.revision = l.revision
	}
	g.nodes[c.NodeID] = socketMember{c, l.revision}
	if !w.running {
		w.running = true
		go s.watchSockets()
	}
	w.Unlock()
	var expiry *time.Timer
	if !l.expires.IsZero() {
		expiry = time.AfterFunc(time.Until(l.expires), c.Close)
	}
	return func() {
		if expiry != nil {
			expiry.Stop()
		}
		w.Lock()
		if g.nodes[c.NodeID].conn == c {
			delete(g.nodes, c.NodeID)
			if len(g.nodes) == 0 {
				delete(w.groups, key)
			}
		}
		w.Unlock()
	}
}

func (s *Server) watchSockets() {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for range tick.C {
		if !s.refreshSockets() {
			return
		}
	}
}

type socketSnapshot struct {
	group    *socketGroup
	revision int64
}

// Idle work scales with policy scopes, independent of the number of nodes.
func (s *Server) refreshSockets() bool {
	w := &s.socketChanges
	w.Lock()
	if len(w.groups) == 0 {
		w.running = false
		w.Unlock()
		return false
	}
	groups := make(map[socketGroupKey]socketSnapshot, len(w.groups))
	for key, g := range w.groups {
		groups[key] = socketSnapshot{g, g.revision}
	}
	w.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	for len(groups) > 0 {
		var scopes []string
		var size int
		var since int64 = -1
		batch := map[socketGroupKey]socketSnapshot{}
		for key, snap := range groups {
			scopes = append(scopes, key.scope)
			size += len(key.scope) + 20
			if since < 0 || since > snap.revision {
				since = snap.revision
			}
			batch[key] = snap
			delete(groups, key)
			if len(scopes) >= 64 || size >= 4800 {
				break
			}
		}
		delta, ok := s.socketUpdates(ctx, scopes, since)
		var stale []*Conn
		w.Lock()
		for key, snap := range batch {
			g := snap.group
			if w.groups[key] != g {
				continue
			}
			if !ok || *delta.Head < snap.revision || delta.Policies[key.scope] != key.policy {
				for _, member := range g.nodes {
					stale = append(stale, member.conn)
				}
				continue
			}
			for _, change := range delta.Nodes {
				if member, found := g.nodes[change.ID]; found && member.authorized < change.Revision {
					stale = append(stale, member.conn)
				}
			}
			// Don't skip a change if a late handshake lowered the cursor during I/O.
			if g.revision == snap.revision {
				g.revision = *delta.Head
			}
		}
		w.Unlock()
		for _, c := range stale {
			c.Close()
		}
	}
	return true
}

func (s *Server) socketUpdates(ctx context.Context, scopes []string, since int64) (socketDelta, bool) {
	var d socketDelta
	u, err := s.resolveUpstream(socketPath)
	if err != nil {
		return d, false
	}
	raw, _ := json.Marshal(scopes)
	u.RawQuery = url.Values{"scopes": {string(raw)}, "since": {strconv.FormatInt(since, 10)}}.Encode()
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return d, false
	}
	req.Header.Set(hopKey, s.EntrySecret)
	resp, err := nodeUpstreamClient.Do(req)
	if err != nil {
		return d, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return d, false
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&d)
	return d, err == nil && d.Head != nil && d.Nodes != nil && d.Policies != nil
}
