package gateway

import (
	"context"
	"crypto/subtle"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// The TLS terminator overwrites these inputs. Never rebuild them from a
// client-provided forwarded host, tenant selector, or WebSocket message.
type entryKey struct{}
type entry struct{ host, cert, external, version, clientIP string }

const hopKey = "X-MyNet-Hop-Key"

func (s *Server) fromEntry(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get(hopKey)
		e := entry{r.Host, r.Header.Get("X-MyNet-Hop-Cert"), r.Header.Get("X-MyNet-Verified-External-Host"), r.Header.Get("X-MyNet-Verified-Policy-Version"), ""}
		if values := r.Header.Values("X-MyNet-Verified-Client-IP"); len(values) == 1 {
			if ip, err := netip.ParseAddr(values[0]); err == nil && ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsMulticast() {
				e.clientIP = ip.Unmap().String()
			}
		}
		for _, h := range []string{"X-Real-IP", "X-Forwarded-For", "X-Forwarded-Proto", "Forwarded", "CF-Connecting-IP", "True-Client-IP"} {
			r.Header.Del(h)
		}
		for k := range r.Header {
			low := strings.ToLower(k)
			if strings.HasPrefix(low, "x-mynet-hop-") || strings.HasPrefix(low, "x-mynet-verified-") || low == "x-mynet-external-host" || low == "x-original-host" {
				r.Header.Del(k)
			}
		}
		if s.EntrySecret != "" {
			if subtle.ConstantTimeCompare([]byte(key), []byte(s.EntrySecret)) != 1 || r.Host == "" {
				http.Error(w, "trusted entry required", 403)
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), entryKey{}, e))
		} else if key != "" || e.cert != "" {
			http.Error(w, "trusted entry not configured", 503)
			return
		}
		next(w, r)
	}
}

func (s *Server) forwardEntry(req *http.Request) {
	e, ok := req.Context().Value(entryKey{}).(entry)
	if !ok {
		return
	}
	req.Host = e.host
	if e.clientIP != "" {
		req.Header.Set("X-Real-IP", e.clientIP)
		req.Header.Set("X-Forwarded-For", e.clientIP)
		req.Header.Set("X-MyNet-Hop-Client-IP", e.clientIP)
	}
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set(hopKey, s.EntrySecret)
	req.Header.Set("X-MyNet-Hop-Cert", e.cert)
	req.Header.Set("X-MyNet-Hop-External", e.external)
	req.Header.Set("X-MyNet-Hop-Version", e.version)
}

// Laravel owns node membership and binding policy. Recheck before registering
// presence and on a timer even for idle sockets. Never follow redirects.
func (s *Server) checkSocket(ctx context.Context, node string) bool {
	u, err := s.resolveUpstream("/_internal/gateway/entry-verify")
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return false
	}
	req.Header.Set(NodeIDHeader, node)
	s.forwardEntry(req)
	resp, err := nodeUpstreamClient.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusNoContent
}

func (s *Server) watchEntry(ctx context.Context, c *Conn) {
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if !s.checkSocket(ctx, c.NodeID) {
				c.Close()
				return
			}
		}
	}
}
