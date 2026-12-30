package mynet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type smartDNSRuntime struct {
	plan       SmartDNSPlan
	active     func(context.Context) *smartDNSRuntime
	retired    chan struct{}
	endpoints  map[string]*smartEndpoint
	transports map[string]*http.Transport
	pools      map[string][]string
	cache      *dnsRespCache
	block      *dnsAdBlock
	lan        []netip.Prefix
	local      map[netip.Addr]bool
	slots      chan struct{}
	current    func() bool
	install    func(string, []string, time.Duration) error
}

func newSmartDNSRuntime(plan SmartDNSPlan, block *dnsAdBlock) *smartDNSRuntime {
	s := &smartDNSRuntime{plan: plan, pools: plan.pools(), cache: newDNSRespCache(), block: block, slots: make(chan struct{}, 96), endpoints: map[string]*smartEndpoint{}, transports: map[string]*http.Transport{}, local: map[netip.Addr]bool{}, current: func() bool { return true }, install: GatewayRoutingAddTargets}
	for _, prefix := range plan.ProtectedLAN {
		if v, e := netip.ParsePrefix(prefix); e == nil {
			s.lan = append(s.lan, v)
		}
	}
	if ips, e := net.InterfaceAddrs(); e == nil {
		for _, v := range ips {
			if ip, e := netip.ParsePrefix(v.String()); e == nil {
				s.local[ip.Addr().Unmap()] = true
			}
		}
	}
	binds := map[string]bool{"": true}
	for _, source := range plan.Sources {
		binds[source.Bind] = true
	}
	for bind := range binds {
		s.transports[bind] = smartDoHTransport(bind)
		for pool, eps := range s.pools {
			if bind != "" && pool != "trusted" {
				continue
			}
			for _, ep := range eps {
				h := SmartDNSHealth{Pool: pool, Bind: bind, Endpoint: smartEndpointLabel(ep), State: "unknown"}
				s.endpoints[smartBindKey(bind, pool, ep)] = &smartEndpoint{SmartDNSHealth: h, addr: ep}
			}
		}
	}
	return s
}

func (s *smartDNSRuntime) source(ip netip.Addr, protected bool) (SmartDNSSource, bool) {
	ip = ip.Unmap()
	if v, ok := s.plan.Sources[ip.String()]; ok {
		return v, !v.Deny
	}
	if s.plan.AllowLocal && (ip.IsLoopback() || s.local[ip]) {
		return SmartDNSSource{View: "gateway"}, true
	}
	if protected {
		for _, prefix := range s.lan {
			if prefix.Contains(ip) {
				return SmartDNSSource{View: "protected"}, true
			}
		}
	}
	return SmartDNSSource{}, false
}

func (s *smartDNSRuntime) answer(ctx context.Context, src netip.Addr, protected bool, q []byte) []byte {
	source, ok := s.source(src, protected)
	if !ok || !s.current() {
		return dnsFailure(q)
	}
	if len(q) < 12 || q[2]&0xf8 != 0 || binary.BigEndian.Uint16(q[4:]) != 1 || binary.BigEndian.Uint32(q[6:]) != 0 {
		return nil
	}
	name, next, e := parseDNSQName(q, 12)
	if e != nil || next+4 > len(q) || binary.BigEndian.Uint16(q[next+2:]) != 1 {
		return dnsFailure(q)
	}
	// A forwarded EDNS client-subnet or cookie leaks the client's identity.
	// Preserve only the advertised size and DNSSEC request bit on a plain OPT.
	tail := next + 4
	switch binary.BigEndian.Uint16(q[10:]) {
	case 0:
		if len(q) != tail {
			return dnsFailure(q)
		}
	case 1:
		if len(q) < tail+11 || q[tail] != 0 || binary.BigEndian.Uint16(q[tail+1:]) != 41 || int(binary.BigEndian.Uint16(q[tail+9:])) != len(q)-tail-11 {
			return dnsFailure(q)
		}
		clean := append([]byte{}, q[:tail+11]...)
		clear(clean[tail+5:])
		clean[tail+7] = q[tail+7] & 0x80
		q = clean
	default:
		return dnsFailure(q)
	}
	name = normalizeDomainName(name)
	if s.block != nil && s.block.blocked(name) {
		return dnsBlockedAnswer(q)
	}
	private := smartPrivateName(name, s.plan.PrivateDomains)
	direct, proxy := smartMatches(name, source.Direct), smartMatches(name, source.Proxied)
	if direct && proxy {
		return dnsFailure(q)
	}
	useExit := source.Trusted
	switch source.Scope {
	case "only_list":
		useExit = proxy
	case "except_list":
		useExit = !direct
	case "all_external":
		useExit = true
	case "local":
		useExit = false
	case "smart":
		useExit = proxy || useExit && !direct
	}
	pool, bind := "local", ""
	if private {
		if _, known := s.plan.Sources[src.String()]; !known && !(s.plan.AllowLocal && (src.IsLoopback() || s.local[src])) {
			return dnsFailure(q)
		}
		pool = "private"
	} else if protected || useExit {
		pool = "trusted"
		if useExit {
			bind = source.Bind
		}
	} else if len(s.pools["local"]) == 0 && len(s.plan.Local) == 0 {
		pool = "trusted"
	}
	dynamic := !private && (source.Scope == "only_list" && proxy || source.Scope == "except_list" && direct)
	if dynamic && queryType(q) != 1 {
		return dnsFailure(q)
	}
	view := GatewayDNSView{ID: src.String() + "/" + source.View, Upstream: bind + "/" + pool}
	key := view.cacheKey(q)
	ans := s.cache.get(key, binary.BigEndian.Uint16(q))
	cached := ans != nil
	if !cached {
		ans = s.queryPool(ctx, bind, pool, q)
	}
	if ans == nil || ctx.Err() != nil || !s.current() {
		return dnsFailure(q)
	}
	if pool != "trusted" && (ans[3]&15 == 5 || smartFilterAddress(ans)) {
		// Do not install a routing lease or count a policy block as trial traffic.
		return ans
	}
	if s.block != nil && s.block.blockedAlias(ans) {
		return dnsBlockedAnswer(q)
	}
	ttl := limitDNSResponseTTL(ans, uint32(dnsCacheMaxTTL/time.Second))
	if dynamic {
		ips := extractDNSAnswerAIDs(ans)
		if len(ips) > 0 && (ttl <= 0 || s.install == nil || s.install(src.String(), ips, ttl) != nil) {
			return dnsFailure(q)
		}
	}
	if !s.current() {
		return dnsFailure(q)
	}
	if !cached && ttl > 0 && len(ans) <= 4096 {
		s.cache.put(key, ans, ttl)
	}
	if s.plan.Trial != "" && s.plan.Until > time.Now().Unix() && !private && queryType(q) == 1 && ttl > 0 && len(ans) > 3 && ans[3]&15 == 0 {
		observeAnswer(s.plan.Trial, src, extractDNSAnswerAIDs(ans), ttl)
	}
	return ans
}

// Resolvers can discard TC replies without a matching question instead
// of falling back to TCP. Drop all records, including any client OPT.
func smartTruncated(q, resp []byte) []byte {
	_, end, err := parseDNSQName(q, 12)
	if err != nil || end+4 > len(q) || end+4 > 512 || len(resp) < 12 {
		return nil
	}
	out := append([]byte(nil), q[:end+4]...)
	copy(out[:4], resp[:4])
	out[2] |= 2
	clear(out[6:12])
	return out
}

// The sockets and admission limit survive a plan change. A response
// from a retired generation must never be delivered or reused as a cache hit.
func (s *smartDNSRuntime) serving(ctx context.Context) *smartDNSRuntime {
	if s.active != nil {
		return s.active(ctx)
	}
	return s
}

func (s *smartDNSRuntime) dispatch(ctx context.Context, src netip.Addr, protected bool, q []byte) []byte {
	for attempt := 0; attempt < 2; attempt++ {
		current := s.serving(ctx)
		if current == nil {
			return dnsFailure(q)
		}
		if _, ok := current.source(src, protected); !ok {
			return nil
		}
		response := current.answer(ctx, src, protected, q)
		if current.current() {
			return response
		}
	}
	return dnsFailure(q)
}

func (s *smartDNSRuntime) udp(ctx context.Context, c *net.UDPConn, protected bool) error {
	buf := make([]byte, 4096)
	for {
		n, peer, e := c.ReadFromUDPAddrPort(buf)
		if e != nil {
			return e
		}
		if n < 12 || n == len(buf) {
			continue
		}
		if s.active == nil {
			if _, ok := s.source(peer.Addr(), protected); !ok {
				continue
			}
		}
		select {
		case s.slots <- struct{}{}:
		default:
			continue
		}
		q := append([]byte{}, buf[:n]...)
		go func() {
			defer func() { <-s.slots }()
			resp := s.dispatch(ctx, peer.Addr(), protected, q)
			if len(resp) > 512 {
				maxSize := 512
				if _, off, e := parseDNSQName(q, 12); e == nil && off+9 <= len(q) && binary.BigEndian.Uint16(q[10:]) == 1 && q[off+4] == 0 && binary.BigEndian.Uint16(q[off+5:]) == 41 {
					maxSize = min(1232, max(512, int(binary.BigEndian.Uint16(q[off+7:]))))
				}
				if len(resp) > maxSize {
					resp = smartTruncated(q, resp)
				}
			}
			if len(resp) > 0 && ctx.Err() == nil {
				_, _ = c.WriteToUDPAddrPort(resp, peer)
			}
		}()
	}
}

func (s *smartDNSRuntime) tcp(ctx context.Context, l *net.TCPListener, protected bool) error {
	for {
		c, e := l.AcceptTCP()
		if e != nil {
			return e
		}
		src := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
		cur := s.serving(ctx)
		if cur == nil {
			c.Close()
			continue
		}
		if _, ok := cur.source(src, protected); !ok {
			c.Close()
			continue
		}
		select {
		case s.slots <- struct{}{}:
		default:
			c.Close()
			continue
		}
		go func() {
			defer func() { c.Close(); <-s.slots }()
			stop := context.AfterFunc(ctx, func() { _ = c.Close() })
			defer stop()
			if c.SetDeadline(time.Now().Add(15*time.Second)) != nil {
				return
			}
			for i := 0; i < 16 && ctx.Err() == nil; i++ {
				var header [2]byte
				if _, e := io.ReadFull(c, header[:]); e != nil {
					return
				}
				n := binary.BigEndian.Uint16(header[:])
				if n < 12 || n > 4096 {
					return
				}
				q := make([]byte, n)
				if _, e := io.ReadFull(c, q); e != nil {
					return
				}
				a := s.dispatch(ctx, src, protected, q)
				if len(a) == 0 || ctx.Err() != nil {
					return
				}
				binary.BigEndian.PutUint16(header[:], uint16(len(a)))
				if _, e := c.Write(header[:]); e != nil {
					return
				}
				if _, e := c.Write(a); e != nil {
					return
				}
			}
		}()
	}
}

// Both sockets for both services must be bound before publishing readiness.
// A projection replacement invalidates the current generation even on systems
// where the daemon has not yet delivered the reload signal.
func runSmartDNS(ctx context.Context, plan SmartDNSPlan, initial os.FileInfo) error {
	block, _, e := loadDNSAdBlock()
	if e != nil {
		return e
	}
	ctx, cancel := context.WithCancel(ctx)
	s := newSmartDNSRuntime(plan, block)
	var live atomic.Pointer[smartDNSRuntime]
	reload := make(chan struct{}, 1)
	bind := func(runtime *smartDNSRuntime, inode os.FileInfo) {
		runtime.current = func() bool {
			st, e := os.Stat(smartPlanPath())
			return e == nil && inode != nil && os.SameFile(inode, st)
		}
		runtime.retired = make(chan struct{})
		if previous := live.Swap(runtime); previous != nil {
			close(previous.retired)
		}
	}
	bind(s, initial)
	listener := &smartDNSRuntime{slots: s.slots}
	listener.active = func(ctx context.Context) *smartDNSRuntime {
		r := live.Load()
		if r.current() {
			return r
		}
		select {
		case reload <- struct{}{}:
		default:
		}
		// A pending request may wait for the new validated view, never for
		// an answer from the old view. The common path uses no timer.
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
			return nil
		case <-r.retired:
			return live.Load()
		}
	}
	var wg sync.WaitGroup
	var closes []io.Closer
	published := false
	defer func() {
		cancel()
		for _, c := range closes {
			c.Close()
		}
		wg.Wait()
		for _, tr := range live.Load().transports {
			tr.CloseIdleConnections()
		}
		if published {
			_ = os.Remove(smartStatusPath())
		}
	}()
	errCh := make(chan error, 4)
	for i, addr := range []string{plan.Listen, plan.ProtectedListen} {
		ap := netip.MustParseAddrPort(addr)
		u, e := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(ap))
		if e != nil {
			return e
		}
		closes = append(closes, u)
		l, e := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(ap))
		if e != nil {
			return e
		}
		closes = append(closes, l)
		wg.Add(2)
		go func() { defer wg.Done(); errCh <- listener.udp(ctx, u, i == 1) }()
		go func() { defer wg.Done(); errCh <- listener.tcp(ctx, l, i == 1) }()
	}
	if !s.current() {
		return errors.New("DNS projection changed during startup")
	}
	if e = smartWrite(smartStatusPath(), s.status()); e != nil {
		return e
	}
	published = true
	startMonitor := func(r *smartDNSRuntime) context.CancelFunc {
		monitorCtx, stop := context.WithCancel(ctx)
		go r.monitor(monitorCtx)
		return stop
	}
	stopMonitor := startMonitor(s)
	defer func() { stopMonitor() }()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case e := <-errCh:
			return fmt.Errorf("smart DNS listener: %w", e)
		case <-hup:
		case <-reload:
		case <-tick.C:
		}
		current := live.Load()
		if !current.current() {
			inode, err := os.Stat(smartPlanPath())
			if err != nil {
				return nil
			}
			next, err := ReadSmartDNSPlan()
			if err != nil {
				return err
			}
			if next.Listen != plan.Listen || next.ProtectedListen != plan.ProtectedListen {
				return nil
			}
			filter, _, err := loadDNSAdBlock()
			if err != nil {
				return err
			}
			fresh := newSmartDNSRuntime(next, filter)
			stopMonitor()
			for _, tr := range current.transports {
				tr.CloseIdleConnections()
			}
			bind(fresh, inode)
			if !fresh.current() {
				continue
			}
			stopMonitor = startMonitor(fresh)
			current = fresh
		}
		if err := smartWrite(smartStatusPath(), current.status()); err != nil {
			return err
		}
	}
}
