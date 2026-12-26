package nodehttp

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type observation struct {
	host, nonce    string
	sent, observed time.Time
	endpoint       netip.AddrPort
}

// Only invoked for the active client's same-origin TLS heartbeat. Leave
// name resolution and the atomic handoff off the heartbeat's critical path.
func (s *sampler) native(dir, host, ticket, receipt string, current func() bool) bool {
	fields := strings.Fields(receipt)
	if dir == "" || len(fields) == 0 || fields[0] != "v1" || len(ticket) != 48 {
		return false
	}
	if _, e := hex.DecodeString(ticket); e != nil {
		return false
	}
	if _, e := os.Stat(filepath.Join(dir, "probe.enabled")); e != nil {
		return false
	}
	s.mu.Lock()
	old := s.nativeState
	next := observation{host: host, nonce: ticket[:24], sent: time.Now()}
	if old.host == host && len(fields) == 3 && fields[1] == old.nonce && time.Since(old.sent) < 80*time.Second {
		next.observed = old.sent
		next.endpoint, _ = netip.ParseAddrPort(fields[2])
	}
	s.nativeState = next
	s.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		ip, ok := s.resolveObservation(ctx, host, true)
		if !ok || !ip.Is4() {
			return
		}
		raw := ip.As4()
		f, e := os.CreateTemp(dir, ".observation-*")
		if e != nil {
			return
		}
		defer os.Remove(f.Name())
		_, e = fmt.Fprintf(f, "%d %d %s\n", next.sent.Unix(), binary.BigEndian.Uint32(raw[:]), ticket)
		if f.Close() != nil || e != nil || !current() {
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.nativeState.nonce == next.nonce {
			_ = os.Rename(f.Name(), filepath.Join(dir, "probe.need.udp"))
		}
	}()
	return true
}

func (s *sampler) classify(sample string, local []net.Addr, now time.Time) (string, int64) {
	parts := strings.Split(sample, ",")
	s.mu.Lock()
	state := s.nativeState
	s.mu.Unlock()
	if len(parts) == 2 && parts[0] == "denied" {
		ts, e := strconv.ParseInt(parts[1], 10, 64)
		if e == nil && ts <= now.Unix()+1 && ts > now.Unix()-75 && !state.endpoint.IsValid() && now.Sub(state.sent) < 75*time.Second {
			return "UDP_BLOCKED", ts + 75
		}
		return "", 0
	}
	if len(parts) != 5 || parts[0] != "single" {
		return mapping(sample, local, now)
	}
	if !state.endpoint.IsValid() || now.Sub(state.observed) >= 75*time.Second {
		return "", 0
	}
	ip := state.endpoint.Addr().Unmap()
	if !ip.Is4() {
		return "", 0
	}
	raw := ip.As4()
	if parts[2] != strconv.FormatUint(uint64(binary.BigEndian.Uint32(raw[:])), 10) || parts[4] != strconv.Itoa(int(state.endpoint.Port())) {
		return "", 0
	}
	ts, e := strconv.ParseInt(parts[1], 10, 64)
	port, pe := strconv.ParseUint(parts[3], 10, 16)
	if e != nil || ts > now.Unix()+1 || ts <= now.Unix()-75 || pe != nil || port == 0 || !ip.IsGlobalUnicast() || state.endpoint.Port() == 0 {
		return "", 0
	}
	return fixedMapping(net.IP(raw[:]), local, uint16(port) == state.endpoint.Port(), min(ts, state.observed.Unix())+75)
}
