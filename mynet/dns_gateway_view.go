package mynet

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
)

// GatewayDNSView binds one authorized policy snapshot to one validated upstream.
// ID must distinguish network, device binding, policy revision and exit.
type GatewayDNSView struct {
	ID       string
	Upstream string
}

// SetViewResolver installs a concurrency-safe, immutable source mapping before
// cache lookup. A nil resolver explicitly opts back into legacy shared mode.
// Install a new snapshot on every authorization or binding change. The caller
// must establish the trusted ingress, never infer device identity from a port.
func (s *GatewayDNSServer) SetViewResolver(resolve func(netip.AddrPort) (GatewayDNSView, bool)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.viewResolver = resolve
	s.cache = newDNSRespCache()
}

func (v GatewayDNSView) cacheKey(query []byte) string {
	// Only the transaction ID can change on reuse. Include class, flags and
	// EDNS options without retaining an unbounded wire query in the cache key.
	return fmt.Sprintf("%q/%q/%x", v.ID, v.Upstream, sha256.Sum256(query[2:]))
}
